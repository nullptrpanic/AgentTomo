#!/usr/bin/env bash
set -euo pipefail

url=''
key=''
agent_id=''
env_id=''
session_id=''
prompt=''

usage() {
  cat <<EOF
用法：
  ${0##*/} --url URL --key KEY --agent AGENT_ID [--env ENV_ID] [--session SESSION_ID] "提示词"

参数：
  --url URL          Runtime 网关地址（必填）
  --key KEY          Runtime API Key，传 - 隐藏输入（必填）
  --agent ID         Agent ID（必填）
  --env ID           Cloud Environment ID，需沙箱时必填（可选）
  --session ID       复用或指定会话 ID（可选）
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
    --url) need_val "$1" "${2-}"; url=$2; shift 2 ;;
    --key) need_val "$1" "${2-}"; key=$2; shift 2 ;;
    --agent) need_val "$1" "${2-}"; agent_id=$2; shift 2 ;;
    --env) need_val "$1" "${2-}"; env_id=$2; shift 2 ;;
    --session) need_val "$1" "${2-}"; session_id=$2; shift 2 ;;
    --) shift; if [[ $# -gt 0 ]]; then prompt=$*; fi; break ;;
    -*) usage >&2; die "未知参数：$1" 2 ;;
    *) [[ -z $prompt ]] || { usage >&2; die "多余位置参数：$1" 2; }; prompt=$1; shift ;;
  esac
done

url=${url%/}
[[ -n $url ]] || { usage >&2; die '必须提供 --url' 2; }
[[ -n $key ]] || { usage >&2; die '必须提供 --key（可用 - 隐藏输入）' 2; }
[[ -n $agent_id ]] || { usage >&2; die '必须提供 --agent' 2; }
[[ -n $prompt ]] || { usage >&2; die '必须提供提示词' 2; }

if [[ $key == '-' ]]; then
  key=''
  IFS= read -rsp 'Runtime API Key: ' key || true
  if [[ -t 0 ]]; then printf '\n' >&2; fi
fi
[[ -n $key && $key != *[[:space:]]* ]] || die 'API Key 不能为空或包含空白字符' 2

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
  # Never include upstream bodies or URLs in diagnostics.
  curl -q -s --path-as-is --connect-timeout 10 --max-time 180 -H @- \
    -o "$body_file" -w '%{http_code}' "$@" <<<"$hdrs" || die "网络请求失败（curl $?）"
}

capture_xsid() {
  local val
  val=$(awk 'tolower($1)=="x-session-id:" {sub(/\r$/,""); print $2; exit}' "$hdr_file" || true)
  if [[ -n $val ]]; then
    x_session_id=$val
  fi
}

verify_bound_state() {
  jq -e --arg aid "$agent_id" --arg env "$env_id" '
    .state.agentId == $aid and ($env == "" or .state.environmentId == $env)
  ' "$body_file" >/dev/null 2>&1 || die '会话绑定校验失败，已停止发送'
}

open_session() {
  local path='/apps/harness_agent/users/demo/sessions' status create_body created_id
  create_body=$(jq -n --arg aid "$agent_id" --arg env "$env_id" '
    {agentId: $aid} + (if ($env | length) > 0 then {environmentId: $env} else {} end)
  ')

  if [[ -n $session_id ]]; then
    path+="/$(jq -nr --arg id "$session_id" '$id | @uri')"
    status=$(api -D "$hdr_file" "$url$path")
    case "$status" in
      200)
        capture_xsid
        verify_bound_state
        return 0
        ;;
      404) ;;
      *) die "查询会话失败（HTTP ${status}）" ;;
    esac
  fi

  status=$(api -D "$hdr_file" -X POST --data-binary "$create_body" "$url$path")
  if [[ $status != 2?? ]]; then
    if [[ -n $session_id && ( $status == 400 || $status == 409 ) ]]; then
      status=$(api -D "$hdr_file" "$url$path")
      if [[ $status == 200 ]]; then
        capture_xsid
        verify_bound_state
        return 0
      fi
    fi
    die "创建会话失败（HTTP ${status}）"
  fi

  capture_xsid
  created_id=$(jq -er '.id | strings | select(length > 0 and (test("[[:cntrl:]]") | not))' "$body_file" 2>/dev/null) ||
    die '创建会话响应缺少有效 id'
  [[ -z $session_id || $created_id == "$session_id" ]] || die '服务端返回的会话 ID 与指定值不一致'
  session_id=$created_id
  verify_bound_state
}

open_session

run_body=$(jq -n --arg sid "$session_id" --arg text "$prompt" '{
  appName: "harness_agent",
  userId: "demo",
  sessionId: $sid,
  newMessage: {role: "user", parts: [{text: $text}]},
  streaming: true
}')

status=$(api -N -H 'Accept: text/event-stream' -X POST --data-binary "$run_body" "$url/run_sse")
[[ $status == 2?? ]] || die "发送消息失败（HTTP ${status}）"

# Only the latest message is the answer. Its full text supersedes its own
# deltas. A tool call or a non-partial finish closes that message.
text=$(awk '
  { sub(/\r$/, "") }
  /^event: *error[[:space:]]*$/ { exit 1 }
  /^data:/ {
    sub(/^data: */, "")
    if ($0 ~ /^\[DONE\][[:space:]]*$/) exit
    print
  }
' "$body_file" | jq -ner '
  def failed:
    .error != null or
    any(.errorMessage, .error_message, .errorCode, .error_code; . != null and . != "");

  def tools($parts):
    reduce $parts[] as $part (.;
      ($part.functionCall // $part.function_call) as $call
      | ($part.functionResponse // $part.function_response) as $response
      | if $call then
          if ($call.id // "") == "" then .anonymous += 1
          elif (.calls | has($call.id)) then .
          else .calls[$call.id] = true end
        elif $response then
          if ($response.id // "") != "" then
            if .calls[$response.id] then .calls[$response.id] = false else . end
          elif .anonymous > 0 then .anonymous -= 1 else . end
        else . end);

  reduce inputs as $raw ({last: "", pending: "", finish: "stop", calls: {}, anonymous: 0};
    (if ($raw.data | type) == "object" and $raw.content == null then $raw.data else $raw end) as $ev
    | if ($raw | failed) or ($ev | failed) then error("upstream failure") else . end
    | ($ev.content.parts // $ev.parts // []) as $parts
    | ([$ev.author, $ev.content.role] | any(strings | ascii_downcase == "user")) as $user
    | (if $user then "" else
         [$parts[] | select(.thought != true) | .text | strings] | join("")
       end) as $text
    | if $user and (any($parts[]; .functionCall // .function_call // .functionResponse // .function_response) | not) then .
      elif $ev.partial == true then .pending += $text
      else
        tools($parts)
        | ($ev.finishReason // $ev.finish_reason // "" | ascii_downcase) as $finish
        | if $finish != "" then .finish = $finish else . end
        | if $text != "" then .last = $text | .pending = ""
          elif .pending != "" and ($finish != "" or any($parts[]; .functionCall // .function_call))
          then .last = .pending | .pending = ""
          else . end
      end)
  | if .finish != "stop" or .anonymous != 0 or any(.calls[]; .) then error("incomplete")
    elif .pending != "" then .pending else .last end
' 2>/dev/null) || die 'AgentKit 返回错误、回复不完整或事件格式无效'
[[ -n $text ]] || die '未收到 Agent 的文本回复'
printf 'session_id=%s\n%s\n' "$session_id" "$text"
