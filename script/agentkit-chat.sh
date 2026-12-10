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
  curl -q -sS --path-as-is --connect-timeout 10 --max-time 180 -H @- "$@" <<<"$hdrs"
}

capture_xsid() {
  local val
  val=$(awk 'tolower($1)=="x-session-id:" {sub(/\r$/,""); print $2; exit}' "$hdr_file" || true)
  if [[ -n $val ]]; then
    x_session_id=$val
  fi
}

verify_bound_state() {
  local got_agent got_env state_json
  got_agent=$(jq -r '.state.agentId // ""' "$body_file")
  got_env=$(jq -r '.state.environmentId // ""' "$body_file")
  if [[ $got_agent != "$agent_id" ]] || [[ -n $env_id && $got_env != "$env_id" ]]; then
    state_json=$(jq -c '.state // {}' "$body_file" 2>/dev/null || echo '{}')
    die "会话绑定未生效（Fail-Closed 阻断），返回 state=$state_json"
  fi
}

open_session() {
  local path='/apps/harness_agent/users/demo/sessions' status create_body created_id
  create_body=$(jq -n --arg aid "$agent_id" --arg env "$env_id" '
    {agentId: $aid} + (if ($env | length) > 0 then {environmentId: $env} else {} end)
  ')

  if [[ -n $session_id ]]; then
    path+="/$(jq -nr --arg id "$session_id" '$id | @uri')"
    status=$(api -D "$hdr_file" -o "$body_file" -w '%{http_code}' "$url$path")
    case "$status" in
      200)
        capture_xsid
        verify_bound_state
        return 0
        ;;
      404) ;;
      *) die "查询会话失败（HTTP ${status}）：$(cat "$body_file")" ;;
    esac
  fi

  status=$(api -D "$hdr_file" -o "$body_file" -w '%{http_code}' -X POST --data-binary "$create_body" "$url$path")
  if [[ $status != 2?? ]]; then
    if [[ -n $session_id && ( $status == 400 || $status == 409 ) ]]; then
      status=$(api -D "$hdr_file" -o "$body_file" -w '%{http_code}' "$url$path")
      if [[ $status == 200 ]]; then
        capture_xsid
        verify_bound_state
        return 0
      fi
    fi
    die "创建会话失败（HTTP ${status}）：$(cat "$body_file")"
  fi

  capture_xsid
  created_id=$(jq -er '.id | strings | select(length > 0)' "$body_file") || die '创建会话响应缺少 id'
  [[ -z $session_id || $created_id == "$session_id" ]] || die '服务端返回的会话 ID 与指定值不一致'
  session_id=$created_id
  verify_bound_state
}

open_session
printf 'session_id=%s\n' "$session_id"

run_body=$(jq -n --arg sid "$session_id" --arg text "$prompt" '{
  appName: "harness_agent",
  userId: "demo",
  sessionId: $sid,
  newMessage: {role: "user", parts: [{text: $text}]},
  streaming: true
}')

reply=$(api --fail-with-body -N -H 'Accept: text/event-stream' -X POST --data-binary "$run_body" "$url/run_sse") ||
  die "发送消息失败：$reply"

parsed=$(sed -n -e 's/\r$//' -e '/^data: *\[DONE\][[:space:]]*$/d' -e 's/^data: *//p' <<<"$reply" |
  jq -ers '
    map(.data // .) as $ev
    | [$ev[] | .errorMessage // .error // .errorCode // empty | select(. != "")] as $err
    | if ($err | length) > 0 then error($err[0] | tostring)
      else {
        finals: [$ev[] | select(.partial != true and .author != "user" and .content.role != "user") | (.content.parts // .parts // [])[] | select(.thought != true) | .text // empty],
        partials: [$ev[] | select(.partial == true and .author != "user" and .content.role != "user") | (.content.parts // .parts // [])[] | select(.thought != true) | .text // empty]
      }
      end
  ')

text=$(jq -r 'if (.finals | length) > 0 then (.finals | join("\n")) else (.partials | join("")) end' <<<"$parsed")
[[ -n $text ]] || die '未收到 Agent 的文本回复'
printf '%s\n' "$text"
