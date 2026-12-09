#!/usr/bin/env bash
set -euo pipefail

base="${AGENTKIT_BASE_URL:-}"
key="${AGENTKIT_API_KEY:-${AGENTKIT_RUNTIME_API_KEY:-}}"
app='harness_agent'
user_id="${AGENTKIT_USER_ID:-demo}"
session_id=''
agent_id="${AGENTKIT_AGENT_ID:-}"
workspace_id="${AGENTKIT_WORKSPACE_ID:-}"
env_id="${AGENTKIT_ENVIRONMENT_ID:-}"
sandbox_tool_id="${AGENTKIT_SANDBOX_TOOL_ID:-}"
show_tools=0
timeout=180
prompt=''

usage() {
  cat <<EOF
用法：
  ${0##*/} --url URL --key KEY [绑定参数] [--tools] "你的提示词"

绑定模式（推荐，自动适配服务端字段，不写死版本）：
  ${0##*/} --url URL --key - --agent AGENT_ID --env ENV_ID [--workspace WS_ID] "pwd && curl --version"

临时沙箱覆盖（仅 Legacy KeyAuth 调试，需底层 t-...）：
  ${0##*/} --url URL --key - --sandbox t-xxxx "pwd && curl --version"

常用参数（均可通过环境变量提供）：
  --url URL          Runtime 网关地址            (AGENTKIT_BASE_URL)
  --key KEY          Runtime API Key，- 隐藏输入 (AGENTKIT_API_KEY)
  --agent ID         Agent / Harness ID          (AGENTKIT_AGENT_ID)
  --env ID           Cloud Environment ID env_.. (AGENTKIT_ENVIRONMENT_ID)
  --workspace ID     Workspace ID                (AGENTKIT_WORKSPACE_ID)
  --sandbox ID       临时沙箱 Tool ID (t-...)    (AGENTKIT_SANDBOX_TOOL_ID)
  --session ID       指定/复用会话 ID
  --user ID          用户标识（默认 demo）       (AGENTKIT_USER_ID)
  --tools            在 stderr 打印工具调用
  --timeout SEC      单轮超时秒数（默认 180）
  --prompt TEXT      提示词（也可直接作为最后一个位置参数）
EOF
}

die() {
  printf 'ERROR: %s\n' "$1" >&2
  exit "${2:-1}"
}

need_val() {
  [[ ${2-} == *[![:space:]]* ]] || { usage >&2; die "$1 需要非空值" 2; }
}

while (( $# )); do
  case "$1" in
    -h|--help) usage; exit 0 ;;
    --tools|--show-tools) show_tools=1; shift ;;
    --url|--baseurl) need_val "$1" "${2-}"; base=$2; shift 2 ;;
    --key|--apikey) need_val "$1" "${2-}"; key=$2; shift 2 ;;
    --agent|--agent-id|--harness-id) need_val "$1" "${2-}"; agent_id=$2; shift 2 ;;
    --workspace|--workspace-id) need_val "$1" "${2-}"; workspace_id=$2; shift 2 ;;
    --env|--environment-id) need_val "$1" "${2-}"; env_id=$2; shift 2 ;;
    --sandbox|--sandbox-tool-id) need_val "$1" "${2-}"; sandbox_tool_id=$2; shift 2 ;;
    --session|--sessionid|--session-id) need_val "$1" "${2-}"; session_id=$2; shift 2 ;;
    --user|--userid|--user-id) need_val "$1" "${2-}"; user_id=$2; shift 2 ;;
    --prompt) need_val "$1" "${2-}"; prompt=$2; shift 2 ;;
    --timeout) need_val "$1" "${2-}"; timeout=$2; shift 2 ;;
    --) shift; if [[ $# -gt 0 ]]; then prompt=$*; fi; break ;;
    -*) usage >&2; die "无法识别参数：$1" 2 ;;
    *) [[ -z $prompt ]] || { usage >&2; die "多余位置参数：$1" 2; }; prompt=$1; shift ;;
  esac
done

base=${base%/}
[[ -n $base ]] || { usage >&2; die '必须提供 --url 或 AGENTKIT_BASE_URL' 2; }
[[ -n $key ]] || { usage >&2; die '必须提供 --key（可用 - 隐藏输入）或 AGENTKIT_API_KEY' 2; }
[[ -n $prompt ]] || { usage >&2; die '必须提供提示词（位置参数或 --prompt）' 2; }
[[ $timeout =~ ^[1-9][0-9]*$ ]] || die '--timeout 必须是正整数' 2

if [[ $key == '-' ]]; then
  key=''
  IFS= read -rsp 'Runtime API Key: ' key || true
  if [[ -t 0 ]]; then printf '\n' >&2; fi
fi
[[ -n $key && $key != *[[:space:]]* ]] || die 'API Key 不能为空或包含空白字符' 2

if [[ -n $sandbox_tool_id ]]; then
  if [[ $sandbox_tool_id == env_* ]]; then
    die '--sandbox 需要底层 Sandbox Tool ID (t-...)，不能填 env_...；Cloud Environment 请用 --env' 2
  fi
  [[ -z $agent_id && -z $env_id && -z $workspace_id ]] || die '--sandbox 与 --agent/--env/--workspace 不能混用' 2
fi
if [[ ( -n $env_id || -n $workspace_id ) && -z $agent_id ]]; then
  die '绑定 --env 或 --workspace 时必须同时提供 --agent' 2
fi

hdr_file=$(mktemp)
body_file=$(mktemp)
trap 'rm -f "$hdr_file" "$body_file"' EXIT

x_session_id=''
api() {
  local hdrs
  hdrs=$(printf 'Authorization: Bearer %s\nContent-Type: application/json' "$key")
  if [[ -n $x_session_id ]]; then
    hdrs+=$'\n'"X-Session-Id: $x_session_id"
  fi
  curl -q -sS --path-as-is --connect-timeout 10 --max-time "$timeout" -H @- "$@" <<<"$hdrs"
}

capture_xsid() {
  local val
  val=$(awk 'tolower($1)=="x-session-id:" {sub(/\r$/,""); print $2; exit}' "$hdr_file" || true)
  if [[ -n $val ]]; then
    x_session_id=$val
  fi
}

detect_binding_schema() {
  local spec
  spec=$(api "$base/openapi.json" 2>/dev/null || true)
  if [[ -z $spec ]]; then
    echo 'agent'
    return 0
  fi
  jq -r '
    . as $spec
    | def props:
        if type != "object" then {}
        elif .["$ref"] then ($spec.components.schemas[.["$ref"] | sub("^#/components/schemas/"; "")] // {} | props)
        elif .anyOf then (.anyOf | map(props) | add // {})
        elif .oneOf then (.oneOf | map(props) | add // {})
        elif .allOf then (.allOf | map(props) | add // {})
        else (.properties // {})
        end;
    (
      ((.paths // {}) | to_entries
        | map(select(.key | test("^/apps/[^/]+/users/[^/]+/sessions$")))
        | .[0].value.post.requestBody.content["application/json"].schema // {} | props)
      + ((.components.schemas // {}) | to_entries
        | map(select(.key | test("CreateSession"; "i")) | (.value | props))
        | add // {})
    ) as $p
    | if ($p | has("agentId") or has("agent_id")) then
        if ($p | has("workspaceId") or has("workspace_id")) then "agent_ws" else "agent" end
      elif ($p | has("harness_id") or has("harnessId")) then "harness"
      else "agent"
      end
  ' <<<"$spec" 2>/dev/null || echo 'agent'
}

verify_bound_state() {
  local expect_ws="$1" got_agent got_env got_ws state_json
  [[ -n $agent_id ]] || return 0
  got_agent=$(jq -r '.state.agentId // .state.harness_id // ""' "$body_file")
  got_env=$(jq -r '.state.environmentId // .state.environment_id // ""' "$body_file")
  got_ws=$(jq -r '.state.workspaceId // .state.workspace_id // ""' "$body_file")
  if [[ $got_agent != "$agent_id" ]] ||
     [[ -n $env_id && $got_env != "$env_id" ]] ||
     [[ -n $expect_ws && $got_ws != "$expect_ws" ]]; then
    state_json=$(jq -c '.state // {}' "$body_file" 2>/dev/null || echo '{}')
    die "会话绑定未生效（Fail-Closed 阻断），返回 state=$state_json"
  fi
}

open_session() {
  local user_uri path status create_body='{}' expect_ws='' schema_mode='' created_id
  user_uri=$(jq -nr --arg id "$user_id" '$id | @uri')
  path="/apps/$app/users/$user_uri/sessions"

  if [[ -n $agent_id ]]; then
    schema_mode=$(detect_binding_schema)
    if [[ $schema_mode == 'harness' ]]; then
      [[ -n $workspace_id && -n $env_id ]] || die '当前服务端要求同时提供 --workspace、--agent 和 --env' 2
      expect_ws=$workspace_id
      create_body=$(jq -n --arg ws "$workspace_id" --arg hid "$agent_id" --arg env "$env_id" \
        '{workspace_id: $ws, harness_id: $hid, environment_id: $env}')
    else
      if [[ $schema_mode == 'agent_ws' && -n $workspace_id ]]; then
        expect_ws=$workspace_id
      fi
      create_body=$(jq -n --arg aid "$agent_id" --arg env "$env_id" --arg ws "$expect_ws" '
        {agentId: $aid}
        + (if ($env | length) > 0 then {environmentId: $env} else {} end)
        + (if ($ws | length) > 0 then {workspaceId: $ws} else {} end)
      ')
    fi
  fi

  if [[ -n $session_id ]]; then
    path+="/$(jq -nr --arg id "$session_id" '$id | @uri')"
    status=$(api -D "$hdr_file" -o "$body_file" -w '%{http_code}' "$base$path")
    case "$status" in
      200)
        capture_xsid
        verify_bound_state "$expect_ws"
        return 0
        ;;
      404) ;;
      *) die "查询会话失败（HTTP ${status}）：$(cat "$body_file")" ;;
    esac
  fi

  status=$(api -D "$hdr_file" -o "$body_file" -w '%{http_code}' -X POST --data-binary "$create_body" "$base$path")
  if [[ $status != 2?? ]]; then
    if [[ -n $session_id && ( $status == 400 || $status == 409 ) ]]; then
      status=$(api -D "$hdr_file" -o "$body_file" -w '%{http_code}' "$base$path")
      if [[ $status == 200 ]]; then
        capture_xsid
        verify_bound_state "$expect_ws"
        return 0
      fi
    fi
    die "创建会话失败（HTTP ${status}）：$(cat "$body_file")"
  fi

  capture_xsid
  created_id=$(jq -er '.id | strings | select(length > 0)' "$body_file") || die '创建会话响应缺少 id'
  [[ -z $session_id || $created_id == "$session_id" ]] || die '服务端返回的会话 ID 与指定值不一致'
  session_id=$created_id
  verify_bound_state "$expect_ws"
}

open_session
printf 'session_id=%s\n' "$session_id"

run_body=$(jq -n \
  --arg app "$app" \
  --arg user "$user_id" \
  --arg sid "$session_id" \
  --arg text "$prompt" \
  --arg tid "$sandbox_tool_id" '
  {
    appName: $app,
    userId: $user,
    sessionId: $sid,
    newMessage: {role: "user", parts: [{text: $text}]},
    streaming: true
  }
  + (if ($tid | length) > 0 then {harness: {sandbox: {tool_id: $tid, ttl: 3600}}} else {} end)
')

reply=$(api --fail-with-body -N -H 'Accept: text/event-stream' -X POST --data-binary "$run_body" "$base/run_sse") ||
  die "发送消息失败：$reply"

parsed=$(sed -n -e 's/\r$//' -e '/^data: *\[DONE\][[:space:]]*$/d' -e 's/^data: *//p' <<<"$reply" |
  jq -ers '
    map(.data // .) as $ev
    | [$ev[] | .errorMessage // .error // .errorCode // empty | select(. != "")] as $err
    | if ($err | length) > 0 then error($err[0] | tostring)
      else {
        tools: [$ev[] | select(.partial != true) | (.content.parts // .parts // [])[] | (.functionCall // .function_call // empty)],
        finals: [$ev[] | select(.partial != true and .author != "user" and .content.role != "user") | (.content.parts // .parts // [])[] | select(.thought != true) | .text // empty],
        partials: [$ev[] | select(.partial == true and .author != "user" and .content.role != "user") | (.content.parts // .parts // [])[] | select(.thought != true) | .text // empty]
      }
      end
  ')

if [[ $show_tools -eq 1 ]]; then
  printf 'tool_calls=%s\n' "$(jq -r '.tools | length' <<<"$parsed")" >&2
  jq -c '.tools[]' <<<"$parsed" >&2 || true
fi

text=$(jq -r 'if (.finals | length) > 0 then (.finals | join("\n")) else (.partials | join("")) end' <<<"$parsed")
[[ -n $text ]] || die '未收到 Agent 的文本回复'
printf '%s\n' "$text"
