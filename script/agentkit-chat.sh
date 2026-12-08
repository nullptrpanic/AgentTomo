#!/usr/bin/env bash
set -euo pipefail

mode=''
base=''
app='harness_agent'
user_id='demo'
session_id=''
prompt=''
key=''
ark_key=''
agent_id=''
environment_id=''
agent_version=''
runtime_template_id=''
beta_header='managed-agents-2026-04-01'
refresh_snapshot=0
archive_after=0
show_tools=0
harness_json=''
poll_timeout=180
x_session_id=''

usage() {
  cat <<EOF
用法：
  1) AgentKit MA（ma-infra 纯 HTTP API，推荐）：
     ${0##*/} --mode ma --baseurl URL --apikey MA_KEY --agent-id AGENT_ID --environment-id ENV_ID --ark-key ARK_KEY --prompt TEXT [--sessionid SID] [--archive] [--show-tools]

  2) Harness App（v0.6.3 绑定会话 / 兼容旧版流式 /run_sse）：
     ${0##*/} --mode harness [--baseurl URL] --apikey RUNTIME_KEY --prompt TEXT [--agent-id AGENT_ID] [--environment-id ENV_ID] [--agent-version N] [--refresh-snapshot] [--userid ID] [--sessionid SID] [--harness-file PATH] [--show-tools]

说明：
  - --apikey - / --ark-key - 可在终端交互隐藏输入密钥；也可通过环境变量提供：
    MA 模式：MA_BASE_URL, MA_API_KEY, MA_AGENT_ID, MA_ENVIRONMENT_ID, ARK_API_KEY, MA_RUNTIME_TEMPLATE_ID
    Harness 模式：AGENTKIT_BASE_URL, AGENTKIT_RUNTIME_API_KEY, AGENTKIT_AGENT_ID, AGENTKIT_ENVIRONMENT_ID, AGENTKIT_HARNESS_JSON
  - 省略 --mode 时：若设置了 MA_BASE_URL 或同时传了 --ark-key，自动选 ma；否则走 harness。
EOF
}

argument_error() {
  printf '%s\n' "$1" >&2
  usage >&2
  exit 2
}

while (( $# )); do
  case "$1" in
    -h|--help) usage; exit 0 ;;
    --refresh-snapshot) refresh_snapshot=1; shift; continue ;;
    --archive) archive_after=1; shift; continue ;;
    --show-tools) show_tools=1; shift; continue ;;
    --mode|--baseurl|--apikey|--ark-key|--prompt|--userid|--sessionid|--agent-id|--environment-id|--agent-version|--runtime-template-id|--beta|--harness-file|--harness-json|--timeout) ;;
    *) argument_error "无法识别参数：$1" ;;
  esac
  [[ ${2-} == *[![:space:]]* ]] || argument_error "$1 需要非空值。"
  case "$1" in
    --mode) mode=$2 ;;
    --baseurl) base=$2 ;;
    --apikey) key=$2 ;;
    --ark-key) ark_key=$2 ;;
    --prompt) prompt=$2 ;;
    --userid) user_id=$2 ;;
    --sessionid) session_id=$2 ;;
    --agent-id) agent_id=$2 ;;
    --environment-id) environment_id=$2 ;;
    --agent-version) agent_version=$2 ;;
    --runtime-template-id) runtime_template_id=$2 ;;
    --beta) beta_header=$2 ;;
    --harness-file)
      [[ -r $2 ]] || argument_error "无法读取 --harness-file：$2"
      harness_json=$(cat "$2")
      ;;
    --harness-json) harness_json=$2 ;;
    --timeout) poll_timeout=$2 ;;
  esac
  shift 2
done

if [[ -z $mode ]]; then
  if [[ -n ${MA_BASE_URL-} || -n $ark_key ]]; then
    mode='ma'
  else
    mode='harness'
  fi
fi

case "$mode" in
  ma|harness) ;;
  *) argument_error "--mode 仅支持 ma 或 harness。" ;;
esac

[[ -n $prompt ]] || argument_error '必须指定 --prompt。'
[[ $poll_timeout =~ ^[0-9]+$ && $poll_timeout -gt 0 ]] || argument_error '--timeout 必须是正整数。'

if [[ $mode == 'ma' ]]; then
  [[ -n $base ]] || base=${MA_BASE_URL-}
  [[ -n $key ]] || key=${MA_API_KEY-}
  [[ -n $ark_key ]] || ark_key=${ARK_API_KEY-}
  [[ -n $agent_id ]] || agent_id=${MA_AGENT_ID-}
  [[ -n $environment_id ]] || environment_id=${MA_ENVIRONMENT_ID-}
  [[ -n $runtime_template_id ]] || runtime_template_id=${MA_RUNTIME_TEMPLATE_ID-}
else
  [[ -n $base ]] || base=${AGENTKIT_BASE_URL:-'https://suoaugc1grnqab7h67pnj.apigateway-cn-beijing.volceapi.com'}
  [[ -n $key ]] || key=${AGENTKIT_RUNTIME_API_KEY-}
  [[ -n $agent_id ]] || agent_id=${AGENTKIT_AGENT_ID-}
  [[ -n $environment_id ]] || environment_id=${AGENTKIT_ENVIRONMENT_ID-}
  [[ -n $harness_json ]] || harness_json=${AGENTKIT_HARNESS_JSON-}
fi

base=${base%/}
[[ -n $base ]] || argument_error '必须通过 --baseurl 或环境变量指定服务地址。'
[[ -n $key ]] || argument_error '必须指定 --apikey（或设置对应环境变量）。'

if [[ $key == '-' ]]; then
  key=''
  IFS= read -rsp 'API Key: ' key || true
  if [[ -t 0 ]]; then printf '\n' >&2; fi
fi
[[ -n $key && $key != *[[:space:]]* ]] || argument_error '--apikey 需要有效的密钥值。'

if [[ $ark_key == '-' ]]; then
  ark_key=''
  IFS= read -rsp 'Ark API Key: ' ark_key || true
  if [[ -t 0 ]]; then printf '\n' >&2; fi
fi

# ==============================================================================
# 模式 1：AgentKit MA（ma-infra 纯 HTTP /v1/sessions + /events）
# ==============================================================================
if [[ $mode == 'ma' ]]; then
  ma_api() {
    local extra_hdrs="$1"
    shift
    local hdr_payload
    hdr_payload=$(printf 'x-api-key: %s\nanthropic-beta: %s\nContent-Type: application/json\n' "$key" "$beta_header")
    if [[ -n $extra_hdrs ]]; then
      hdr_payload+=$'\n'"$extra_hdrs"
    fi
    curl -q -sS --path-as-is --connect-timeout 10 --max-time 60 \
      -H @- "$@" <<<"$hdr_payload"
  }

  ma_list_all_events() {
    local sid="$1"
    local after_id=""
    local all='[]'
    while true; do
      local url="$base/v1/sessions/$(jq -nr --arg id "$sid" '$id | @uri')/events?limit=100&order=asc"
      if [[ -n $after_id ]]; then
        url+="&after_id=$(jq -nr --arg id "$after_id" '$id | @uri')"
      fi
      local resp
      resp=$(ma_api "" --fail-with-body "$url") || return 1
      local page_items has_more last_id
      page_items=$(jq -c '.data // []' <<<"$resp")
      all=$(jq -sc '.[0] + .[1]' <(printf '%s\n' "$all") <(printf '%s\n' "$page_items"))
      has_more=$(jq -r '.has_more // false' <<<"$resp")
      last_id=$(jq -r '.last_id // (.data[-1].id // "")' <<<"$resp")
      if [[ $has_more != 'true' || -z $last_id ]]; then
        break
      fi
      after_id=$last_id
    done
    printf '%s' "$all"
  }

  if [[ -z $session_id ]]; then
    [[ -n $agent_id ]] || argument_error 'MA 模式新建会话必须指定 --agent-id（或 MA_AGENT_ID）。'
    [[ -n $environment_id ]] || argument_error 'MA 模式新建会话必须指定 --environment-id（或 MA_ENVIRONMENT_ID）。'
    if [[ -n $ark_key && $ark_key == *[[:space:]]* ]]; then
      argument_error '--ark-key 不能包含空白字符。'
    fi

    create_payload=$(jq -n \
      --arg agent "$agent_id" \
      --arg env "$environment_id" \
      --arg tpl "$runtime_template_id" '
      {agent: $agent, environment_id: $env, title: "CLI 对话"}
      + (if ($tpl | length) > 0 then {runtime_template_id: $tpl} else {} end)
    ')
    idem_key=$(python3 -c 'import uuid; print(uuid.uuid4().hex)')
    extra_hdrs=$(printf 'Idempotency-Key: %s' "$idem_key")
    if [[ -n $ark_key ]]; then
      extra_hdrs=$(printf 'x-ark-key: %s\n%s' "$ark_key" "$extra_hdrs")
    fi
    create_resp=$(ma_api "$extra_hdrs" --data-binary "$create_payload" --write-out $'\n%{http_code}' "$base/v1/sessions")
    create_status=${create_resp##*$'\n'}
    create_body=${create_resp%$'\n'*}
    if [[ $create_status != 2?? ]]; then
      printf '创建 MA Session 失败（HTTP %s）：%s\n' "$create_status" "$create_body" >&2
      exit 1
    fi
    session_id=$(jq -er '.id | strings | select(length > 0)' <<<"$create_body") || {
      echo '创建 MA Session 响应缺少 id。' >&2
      exit 1
    }
  fi

  printf 'session_id=%s\n' "$session_id"

  before_events=$(ma_list_all_events "$session_id")
  before_ids=$(jq -c '[.[].id]' <<<"$before_events")

  msg_payload=$(jq -n --arg text "$prompt" '{
    events: [{type: "user.message", content: [{type: "text", text: $text}]}]
  }')
  send_url="$base/v1/sessions/$(jq -nr --arg id "$session_id" '$id | @uri')/events"
  send_resp=$(ma_api "" --data-binary "$msg_payload" --write-out $'\n%{http_code}' "$send_url")
  send_status=${send_resp##*$'\n'}
  send_body=${send_resp%$'\n'*}
  if [[ $send_status != 2?? ]]; then
    printf '发送 MA 事件失败（HTTP %s）：%s\n' "$send_status" "$send_body" >&2
    exit 1
  fi

  deadline=$(( $(date +%s) + poll_timeout ))
  final_json=''
  while (( $(date +%s) < deadline )); do
    cur_events=$(ma_list_all_events "$session_id")
    state_check=$(jq -n --argjson before "$before_ids" --argjson all "$cur_events" '
      ($before | map({(.): true}) | add // {}) as $seen
      | [$all[] | select($seen[.id] | not)] as $new
      | {
          errors: [$new[] | select(.type == "session.error" or .type == "agent.error")],
          tools: [$new[] | select(.type == "agent.tool_use" or .type == "agent.tool_result")],
          replies: [
            $new[] | select(.type == "agent.message")
            | if (.content | type) == "string" then .content
              else [(.content // [])[] | select(.type == "text") | .text // empty] | join("")
              end
          ],
          completed: (
            reduce $new[] as $e ({has_msg: false, done: false};
              if $e.type == "agent.message" then {has_msg: true, done: false}
              elif $e.type == "session.status_running" then {has_msg: .has_msg, done: false}
              elif $e.type == "session.status_idle" and .has_msg then {has_msg: true, done: true}
              else .
              end
            ) | .done
          )
        }
    ')
    if [[ $(jq -r '.errors | length' <<<"$state_check") -gt 0 ]]; then
      printf 'MA 会话执行失败：%s\n' "$(jq -c '.errors' <<<"$state_check")" >&2
      exit 1
    fi
    if [[ $(jq -r '.completed' <<<"$state_check") == 'true' ]]; then
      final_json=$state_check
      break
    fi
    sleep 1
  done

  if [[ $archive_after -eq 1 ]]; then
    ma_api "" -X POST --output /dev/null \
      "$base/v1/sessions/$(jq -nr --arg id "$session_id" '$id | @uri')/archive" || true
  fi

  if [[ -z $final_json ]]; then
    echo '等待 MA 回复超时。' >&2
    exit 1
  fi

  if [[ $show_tools -eq 1 ]]; then
    tool_count=$(jq -r '.tools | length' <<<"$final_json")
    printf 'tool_events=%s\n' "$tool_count" >&2
    jq -c '.tools[]' <<<"$final_json" >&2 || true
  fi

  jq -r '.replies | join("\n")' <<<"$final_json"
  exit 0
fi

# ==============================================================================
# 模式 2：Harness App（v0.6.3 绑定会话 + X-Session-Id + 流式 /run_sse）
# ==============================================================================
if [[ -n $agent_version && ! $agent_version =~ ^[1-9][0-9]*$ ]]; then
  argument_error '--agent-version 必须是正整数。'
fi
if [[ $refresh_snapshot -eq 1 && -n $agent_version ]]; then
  argument_error '--refresh-snapshot 不能与 --agent-version 同时使用。'
fi
if [[ -n $harness_json ]]; then
  jq -e 'type == "object"' >/dev/null <<<"$harness_json" || argument_error '--harness-json / --harness-file 必须是合法 JSON 对象。'
fi

harness_api() {
  local hdr_payload
  hdr_payload=$(printf 'Authorization: Bearer %s\nContent-Type: application/json\nAccept: text/event-stream' "$key")
  if [[ -n $x_session_id ]]; then
    hdr_payload+=$'\n'"X-Session-Id: $x_session_id"
  fi
  curl -q -sS --path-as-is --connect-timeout 10 --max-time "$poll_timeout" \
    -H @- "$@" <<<"$hdr_payload"
}

session_status() {
  harness_api --output /dev/null --write-out '%{http_code}' "$base$1"
}

open_harness_session() {
  local path status hdr_file body_file body created_id bound_agent
  path="/apps/$app/users/$(jq -nr --arg id "$user_id" '$id | @uri')/sessions"
  if [[ -n $session_id ]]; then
    path+="/$(jq -nr --arg id "$session_id" '$id | @uri')"
    status=$(session_status "$path")
    case "$status" in
      200) return 0 ;;
      404) ;;
      *) printf '查询会话失败（HTTP %s）。\n' "$status" >&2; return 1 ;;
    esac
  fi

  local create_body_json
  create_body_json=$(jq -n \
    --arg aid "$agent_id" \
    --arg eid "$environment_id" \
    --arg ver "$agent_version" '
    {}
    + (if ($aid | length) > 0 then {agentId: $aid} else {} end)
    + (if ($eid | length) > 0 and ($aid | length) > 0 then {environmentId: $eid} else {} end)
    + (if ($ver | length) > 0 and ($aid | length) > 0 then {agentVersion: ($ver | tonumber)} else {} end)
  ')

  hdr_file=$(mktemp)
  body_file=$(mktemp)
  trap 'rm -f "$hdr_file" "$body_file"' RETURN

  status=$(harness_api --dump-header "$hdr_file" --output "$body_file" \
    --data-binary "$create_body_json" --write-out '%{http_code}' "$base$path")
  body=$(cat "$body_file")

  if [[ $status != 2?? ]]; then
    if [[ -n $session_id && ( $status == 400 || $status == 409 ) ]] &&
       [[ $(session_status "$path") == 200 ]]; then return 0; fi
    printf '创建会话失败（HTTP %s）：%s\n' "$status" "$body" >&2
    return 1
  fi

  x_session_id=$(awk 'tolower($1)=="x-session-id:" {sub(/\r$/,""); print $2; exit}' "$hdr_file" || true)

  created_id=$(jq -er '.id | strings | select(length > 0)' <<<"$body") || {
    echo '创建会话的响应缺少 id。' >&2
    return 1
  }
  if [[ -n $session_id && $created_id != "$session_id" ]]; then
    echo '服务端返回的会话 ID 与指定值不一致。' >&2
    return 1
  fi
  session_id=$created_id

  if [[ -n $agent_id ]]; then
    bound_agent=$(jq -r '.state.agentId // .state.agent_id // ""' <<<"$body")
    if [[ -z $bound_agent ]]; then
      printf '警告：已传 agentId=%s，但服务端返回空 state（该 Runtime 尚未启用 v0.6.3 绑定会话模式）。\n' "$agent_id" >&2
    fi
  fi
}

open_harness_session
printf 'session_id=%s\n' "$session_id"

message=$(jq -n \
  --arg app "$app" \
  --arg user "$user_id" \
  --arg sid "$session_id" \
  --arg text "$prompt" \
  --arg ver "$agent_version" \
  --argjson refresh "$refresh_snapshot" \
  --arg harness_raw "$harness_json" '
  {
    appName: $app,
    userId: $user,
    sessionId: $sid,
    newMessage: {role: "user", parts: [{text: $text}]},
    streaming: true
  }
  + (if $refresh == 1 then {refreshSnapshot: true} else {} end)
  + (if ($ver | length) > 0 then {agentVersion: ($ver | tonumber)} else {} end)
  + (if ($harness_raw | length) > 0 then {harness: ($harness_raw | fromjson)} else {} end)
')

reply=$(harness_api --fail-with-body -N --data-binary "$message" "$base/run_sse") || {
  printf '发送消息失败：%s\n' "$reply" >&2
  exit 1
}

parsed=$(sed -n -e '/^data: *\[DONE\][[:space:]]*$/d' -e 's/^data: *//p' <<<"$reply" |
  jq -ers '
    map(.data // .) as $events
    | [$events[] | .errorMessage // .error // .errorCode // empty | select(. != "")] as $errors
    | if ($errors | length) > 0 then error($errors[0] | tostring)
      else
        {
          tools: [
            $events[] | select(.partial != true)
            | (.content.parts // .parts // [])[]
            | (.functionCall // .function_call // empty)
          ],
          finals: [
            $events[] | select(.partial != true and .author != "user" and .content.role != "user")
            | (.content.parts // .parts // [])[]
            | select(.thought != true) | .text // empty
          ],
          partials: [
            $events[] | select(.partial == true and .author != "user" and .content.role != "user")
            | (.content.parts // .parts // [])[]
            | select(.thought != true) | .text // empty
          ]
        }
      end
  ')

if [[ $show_tools -eq 1 ]]; then
  tool_count=$(jq -r '.tools | length' <<<"$parsed")
  printf 'tool_calls=%s\n' "$tool_count" >&2
  jq -c '.tools[]' <<<"$parsed" >&2 || true
fi

text=$(jq -r 'if (.finals | length) > 0 then (.finals | join("\n")) else (.partials | join("")) end' <<<"$parsed")
if [[ -z $text ]]; then
  echo '未收到 Agent 的文本回复' >&2
  exit 1
fi
printf '%s\n' "$text"
