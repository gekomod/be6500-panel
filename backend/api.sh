#!/bin/sh
# ============================================================
# Copyright (c) 2026 Elvin Li (@elvin-li) — All Rights Reserved.
# Modification, derivative works, and commercial use are prohibited. See LICENSE.
#
# 路由器管理面板 - 统一 API 入口
#
# 安全设计：
#   - 密码：openssl passwd -1 比对 /etc/shadow root hash（不修改）
#   - Token：sha256 随机 token，存 /tmp 4 小时过期
#   - Auth：Authorization: Bearer TOKEN（uhttpd 唯一可靠传递的 header）
#   - 输入：仅支持 urlencoded（multipart 在 BusyBox awk 下不可靠）
# ============================================================

# ---------- 工具函数 ----------

# JSON 字符串转义
# R115: 补裸控制字符 → ?（JSON 规范禁止字符串内出现 <0x20 裸字节，JSON.parse
# 直接 "Bad control character" 拒绝整个响应）。proc_list/logs 的 awk 内嵌 jesc
# R104 已做同款处理，这个全局 shell 版一直漏 — ShellCrash task.sh 输出带 ANSI
# 颜色码（ESC=0x1B）是默认行为，crash_task_log / crash_sub_update_log 只要日志
# 里有一个颜色码，前端【任务日志】/【查看更新日志】永远解析失败（沙箱真实
# dispatch 复现）。\r \t 仍先转义保留语义，只有其余控制字符替换。
jesc() {
    awk 'BEGIN{ORS=""} {
        gsub(/\\/, "\\\\");
        gsub(/"/, "\\\"");
        gsub(/\r/, "\\r");
        gsub(/\t/, "\\t");
        gsub(/[\001-\010\013\014\016-\037]/, "?");
        if (NR>1) print "\\n";
        print
    }'
}



# 性能：shell 内建数字校验（替代 echo X | grep -qE '^[0-9]+$'）
_is_num() { case "$1" in ''|*[!0-9]*) return 1 ;; *) return 0 ;; esac; }


# 性能：shell 内建 hex token 校验（替代 echo X | grep -qE '^[a-f0-9]{40,64}$'）
_is_hex_token() {
    case "$1" in '') return 1 ;; esac
    _len=${#1}
    [ "$_len" -lt 40 ] && return 1
    [ "$_len" -gt 64 ] && return 1
    case "$1" in *[!a-f0-9]*) return 1 ;; esac
    return 0
}





# R142: mwan3 端口规格结构校验 + 归一化（纯内建 0 fork）。iptables multiport
# 语法：逗号分段，每段 N 或 N:M（0-65535 且 N≤M），范围只认冒号；槽位上限 15
# （单端口 1 槽、范围 2 槽）。原来只查字符集 [0-9:,-]，连字符范围/越界端口/
# 倒序范围/空段/超槽全能进 uci — mwan3 装载时 multiport 解析必败（iptables
# v1.8 实测："invalid port/service" × 4 形态 + "too many ports"），规则表里
# 显示已保存实则永不匹配（与 15 字符规则名被 mwan3 静默跳过同族）。仪表盘
# P2P 提示文案本身就写 30000-30009 连字符形，用户照抄即中招 → 单连字符段
# 归一化为 iptables 认的冒号形，其余解析必败形返回 1 由调用方显式报错。
# 归一化结果放 _PSN（避免命令替换子壳 fork）
# R197: 前导零段是 R142 漏网的同族装载病灶 — iptables multiport 用
# strtoul(base=0) 解析端口，前导零按 C 八进制读：`030` 装载成功但匹配的是
# 端口 24（静默错配，比装载失败更隐蔽）；`09`/`080`/`0443` 含非八进制数字
# 直接 "invalid port/service" 装载失败 → mwan3 静默跳过该规则（iptables
# v1.8 iptables-translate 实测四形态）。本函数的 _is_num / test -le 全是
# 十进制语义，`030` 一路绿灯进 uci。修复：数值校验通过后剥掉冗余前导零
# （纯内建 0 fork；"0" 保留单零）。只改输出归一化，接受/拒绝集合不变。
_psn_ztrim() {
    _PZ=$1
    while :; do case "$_PZ" in 0?*) _PZ=${_PZ#0} ;; *) break ;; esac; done
}
_ports_norm() {
    _PSN=""; _psn_rest="$1,"; _psn_slots=0
    case "$1" in ''|*[!0-9:,-]*) return 1 ;; esac
    while [ -n "$_psn_rest" ]; do
        _psn_el=${_psn_rest%%,*}
        _psn_rest=${_psn_rest#*,}
        case "$_psn_el" in
            '') return 1 ;;                              # 空段（",," / 首尾逗号）
            *-*) case "$_psn_el" in
                     *-*-*|*-*:*|*:*-*) return 1 ;;      # 多分隔符混排
                     *) _psn_el="${_psn_el%-*}:${_psn_el#*-}" ;;
                 esac ;;
        esac
        case "$_psn_el" in
            *:*)
                _psn_a=${_psn_el%%:*}; _psn_b=${_psn_el#*:}
                case "$_psn_b" in *:*) return 1 ;; esac  # N:M:K 形
                _is_num "$_psn_a" && _is_num "$_psn_b" || return 1
                [ "${#_psn_a}" -le 5 ] && [ "${#_psn_b}" -le 5 ] || return 1
                [ "$_psn_a" -le 65535 ] && [ "$_psn_b" -le 65535 ] && [ "$_psn_a" -le "$_psn_b" ] || return 1
                _psn_ztrim "$_psn_a"; _psn_a=$_PZ
                _psn_ztrim "$_psn_b"; _psn_b=$_PZ
                _psn_el="$_psn_a:$_psn_b"
                _psn_slots=$((_psn_slots + 2))
                ;;
            *)
                _is_num "$_psn_el" || return 1
                [ "${#_psn_el}" -le 5 ] && [ "$_psn_el" -le 65535 ] || return 1
                _psn_ztrim "$_psn_el"; _psn_el=$_PZ
                _psn_slots=$((_psn_slots + 1))
                ;;
        esac
        _PSN="${_PSN:+$_PSN,}$_psn_el"
    done
    [ "$_psn_slots" -le 15 ]
}

# R142: crontab 字段值域校验（busybox 1.36 crond.c ParseField 源码级依据）—
# 越界值按 modvalue 取模回绕，单值越界（如分钟 70）时终止条件 n1==n2 永不成立，
# failsafe 1024 次迭代把整个槽位数组填满后才报 parse error 且**不丢行**：
# `70 6 * * *` 实际按 `* 6 * * *` 执行（06:00-06:59 每分钟一次 — task 104 =
# 更新订阅+重启代理核心，等于每天早上把内核重启 60 遍）。dow=7（vixie 的周日
# 别名）同样回绕填满 = 每天执行；月 0 经 off=-1 变 -1 直接 ary[-1] 越界写 +
# 全零槽位（任务永不执行）。反向区间（50-10）busybox 语义为确定的环绕填充 →
# 放行只查端点值域。元素文法：* | */N | A | A-B | A-B/N（逗号列表），N≥1。
# $1=字段值 $2=低界 $3=高界；纯内建 0 fork
_cron_field() {
    _cfl=$2; _cfh=$3; _cfrest="$1,"
    case "$1" in ''|*[!0-9*/,-]*) return 1 ;; esac
    while [ -n "$_cfrest" ]; do
        _cfe=${_cfrest%%,*}; _cfrest=${_cfrest#*,}
        [ -n "$_cfe" ] || return 1                    # 空段（",," / 首尾逗号）
        case "$_cfe" in
            */*) _cfs=${_cfe#*/}; _cfe=${_cfe%%/*}
                 _is_num "$_cfs" && [ "${#_cfs}" -le 3 ] && [ "$_cfs" -ge 1 ] || return 1 ;;
        esac
        case "$_cfe" in
            '*') ;;
            *-*)
                _cfa=${_cfe%%-*}; _cfb=${_cfe#*-}
                _is_num "$_cfa" && _is_num "$_cfb" || return 1
                [ "${#_cfa}" -le 3 ] && [ "${#_cfb}" -le 3 ] || return 1
                [ "$_cfa" -ge "$_cfl" ] && [ "$_cfa" -le "$_cfh" ] && \
                [ "$_cfb" -ge "$_cfl" ] && [ "$_cfb" -le "$_cfh" ] || return 1
                ;;
            *)
                _is_num "$_cfe" && [ "${#_cfe}" -le 3 ] || return 1
                [ "$_cfe" -ge "$_cfl" ] && [ "$_cfe" -le "$_cfh" ] || return 1
                ;;
        esac
    done
    return 0
}



# 安全：内嵌换行检测 —— 给「正则太结构化、不便安全转 glob」而保留 echo|grep 的少数
# 校验点补堵换行注入（grep 逐行匹配漏洞：值内 %0A 时某行合法即放行、整值继续流向
# sed/curl/crontab sink）。只需查 \n：这些 grep 的字符集都不含 \r，`\r` 会让 `^…$`
# 匹配失败 grep 自身已拒；唯有裸 \n 能让「首行合法、余行是载荷」绕过。
# _LF 为源码内字面换行（0 fork —— 不用 $(printf) 以免每请求多 fork 一个子壳）。
_LF='
'
_has_nl() { case "$1" in *"$_LF"*) return 0 ;; *) return 1 ;; esac; }


# R163: 满盘写不完整检测 — busybox awk 在 ENOSPC 下写出 0 字节 / 半截输出仍
# exit 0（fflush() 返回值是未初始化内存、close() 恒 0，awk 侧无从检测 — 官方
# busybox 沙箱实测），「awk > tmp && mv」链把配置真身换成空壳/半截：wg0.conf
# （含服务端私钥）全 peer 蒸发 + syncconf 装载空配置、DDNS YAML 全域名蒸发 +
# HUP 装载、providers.cfg / known_devices / dnsmasq 分流 conf 同灭 — 且 R130
# cmp 零变更门对空/半截 tmp 恒判「有变更」反而放行 mv，全部回 ok:true（真
# dispatch 满盘沙箱复现：12KB YAML 被 0 字节 tmp 覆盖）。写端 awk END 统一
# 追加 #WAN2ADMIN_TMP_EOF 尾行（顺序写语义：尾行完整落盘 ⟹ 前文全部落盘），
# 本函数验证尾行后用 dd 原地截掉（缩短不需新空间，满盘下恒可行；跨过
# ftruncate 的 tmp 由既有 cron GC 清理）。返回非 0 时调用方 rm tmp + err/
# 跳过 mv，真身零触碰。合法空输出（如删掉清单最后一条）= 整文件恰为尾行。
_TMPEOF='#WAN2ADMIN_TMP_EOF'
tmp_ok() {
    _tsz=$(wc -c < "$1" 2>/dev/null)
    case "$_tsz" in ''|*[!0-9]*) return 1 ;; esac
    _tmk=$(( ${#_TMPEOF} + 1 ))
    if [ "$_tsz" -eq "$_tmk" ]; then
        [ "$(cat "$1" 2>/dev/null)" = "$_TMPEOF" ] || return 1
        _tcut=0
    elif [ "$_tsz" -gt "$_tmk" ]; then
        # 尾部必须恰为 "\n#WAN2ADMIN_TMP_EOF\n"（前一行完整收尾 + 尾行完整）
        [ "$(tail -c $(( _tmk + 1 )) "$1" 2>/dev/null)" = "$(printf '\n%s' "$_TMPEOF")" ] || return 1
        _tcut=$(( _tsz - _tmk ))
    else
        return 1
    fi
    dd if=/dev/null of="$1" bs=1 seek="$_tcut" 2>/dev/null || return 1
}

# R164: 追加写回滚 — busybox ash 内建 echo / cat 的 >> 在 ENOSPC 下是「写到哪算
# 哪」：exit 1 但半截字节已落盘（官方 busybox 沙箱实测 25 字节只落 6 字节，恰好
# 断成 "ipset=" — dnsmasq 2.90 对该形态直接 error 拒绝启动 = 全 LAN DNS 即死；
# wg0.conf 则留无头 [Peer] 半截块，syncconf 从此必败）。原先各写点要么不看退出
# 码照回 ok:true，要么 err 了却把半截毒行留在真身里。追加前记录尺寸，失败时 dd
# 原地截回原长（缩短不需新空间，tmp_ok 同款原理）：真身恢复如初再由调用方 err。
# 文件原不存在（首次追加创建）→ 失败直接删掉；尺寸读不出（几乎不可能）→ 宁留
# 半截不敢乱截。undo 自身恒返回 0（调用方紧接 err，语义不受影响）。
_apw_snap() {
    _APW_F=$1
    _APW_SZ=""
    [ -f "$1" ] || return 0
    _APW_SZ=$(wc -c < "$1" 2>/dev/null)
    case "$_APW_SZ" in '') _APW_SZ="?" ;; *[!0-9]*) _APW_SZ="?" ;; esac
}
_apw_undo() {
    case "$_APW_SZ" in
        '') rm -f "$_APW_F" 2>/dev/null ;;
        *[!0-9]*) ;;
        *) dd if=/dev/null of="$_APW_F" bs=1 seek="$_APW_SZ" 2>/dev/null ;;
    esac
    return 0
}

# R179: uci commit 满盘「静默清空真身」守卫 — libuci uci_file_commit 对
# fflush/fsync 返回值一概不看（uci 源码 file.c 逐行核对 + 真 uci 沙箱 ENOSPC
# 复现）：export 写进 0 字节/半截 tmp 后照样 rename 上 /etc/config/<name>
# 且 exit 0 — 整份配置文件（含未涉及的其它 section）蒸发，且 commit 一进门
# 就先 flush 掉暂存 delta，退出码 / uci changes 双双看不出异常。唯一可靠
# 判据是 commit 后 get 回读目标值：destroy 形态文件空 + delta 空 → get 必空；
# mkstemp 抛 IO（无空闲 inode，rc=1）形态 delta 已被 flush → get 回旧值 —
# 两种失败都与目标值不等。提交前把真身快照进 /tmp（tmpfs；/tmp 不可写时
# 面板本身已不可用），失败时恢复真身（destroy 释放的块恰容纳旧内容）+
# revert 清暂存，由调用方诚实 err。成功路径调用方 rm "$_UCSNAP_T" 即可。
_ucsnap() {
    _UCSNAP_T="/tmp/wan2admin_ucisnap.$$"
    # 先建空文件收紧到 600 再灌内容 — wan2admin 真身 0600（bot token 敏感），
    # 快照不能按默认 umask 泄成 644
    true > "$_UCSNAP_T" 2>/dev/null
    chmod 600 "$_UCSNAP_T" 2>/dev/null
    cat "/etc/config/$1" >> "$_UCSNAP_T" 2>/dev/null
    return 0
}
_ucundo() {
    cmp -s "$_UCSNAP_T" "/etc/config/$1" 2>/dev/null || \
        cat "$_UCSNAP_T" > "/etc/config/$1" 2>/dev/null
    uci -q revert "$1" 2>/dev/null
    rm -f "$_UCSNAP_T" 2>/dev/null
    return 0
}



# 动态定位 ShellCrash 安装目录（优先环境变量 / /etc/profile，再探测常见持久目录）
_crash_dir() {
    if [ -n "${CRASHDIR:-}" ] && [ -d "$CRASHDIR" ]; then
        echo "$CRASHDIR"; return
    fi
    if [ -f /etc/profile ]; then
        _cd=$(awk -F'=' '/^[[:space:]]*(export[[:space:]]+)?CRASHDIR=/{v=$2; gsub(/['\''"\r\t ]/,"",v); print v; exit}' /etc/profile 2>/dev/null)
        case "$_cd" in */ShellCrash) [ -d "$_cd" ] && { echo "$_cd"; return; } ;; esac
    fi
    for _cd in /data/other_vol/ShellCrash /data/ShellCrash /etc/ShellCrash /usr/share/ShellCrash; do
        [ -d "$_cd" ] && { echo "$_cd"; return; }
    done
    [ -d /data/other_vol ] && echo "/data/other_vol/ShellCrash" || echo "/data/ShellCrash"
}

# 原子更新 ShellCrash.cfg 中的单个键（ENVIRON 传值防 awk -v 转义 + tmp_ok 哨兵）
_crash_cfg_set() {
    _ccf=$1; _ckey=$2; _cval=$3
    [ -f "$_ccf" ] || return 1
    grep -qxF "${_ckey}=${_cval}" "$_ccf" 2>/dev/null && return 0
    _cctmp="$(dirname "$_ccf")/.shellcrash.cfg.new.$$"
    _CK="$_ckey" _CV="$_cval" awk '
        BEGIN { k = ENVIRON["_CK"]; v = ENVIRON["_CV"] }
        index($0, k "=") == 1 { print k "=" v; f = 1; next }
        { print }
        END { if (!f) print k "=" v; print "#WAN2ADMIN_TMP_EOF" }
    ' "$_ccf" > "$_cctmp" 2>/dev/null || { rm -f "$_cctmp" 2>/dev/null; return 1; }
    tmp_ok "$_cctmp" || { rm -f "$_cctmp" 2>/dev/null; return 1; }
    mv "$_cctmp" "$_ccf" || { rm -f "$_cctmp" 2>/dev/null; return 1; }
    return 0
}

# 取 ShellCrash db_port — 多处共用（crash_proxy_get / proxies_list / proxy_select / proxy_delay）
# 严格清洗：去引号 / 控制字符 / 空白，纯数字白名单（防 CRLF / 空格注入 curl）
# 失败返回 "0"（调用方判 [ = 0 ] && err）
_crash_db_port() {
    SHELLCRASH_CFG="$(_crash_dir)/configs/ShellCrash.cfg"
    PORT=$(awk -F'=' '$1=="db_port"{v=$2; gsub(/['\''"\r\t ]/,"",v); print v; exit}' "$SHELLCRASH_CFG" 2>/dev/null)
    [ -z "$PORT" ] && PORT=9999
    { _is_num "$PORT" && [ "${#PORT}" -le 5 ] && [ "$PORT" -gt 0 ] && [ "$PORT" -le 65535 ]; } || PORT=0
    echo "$PORT"
}

_crash_capi() {
    _CT=$1; shift
    _CSEC=$(awk '
        /^[[:space:]]*secret=/ {
            v = $0; sub(/^[[:space:]]*secret=/, "", v)
            gsub(/['\''"\r\t ]/, "", v); s = v
        }
        END { if (s != "") print s }
    ' "$(_crash_dir)/configs/ShellCrash.cfg" 2>/dev/null)
    case "$_CSEC" in *[!A-Za-z0-9_.+/=~:@-]*) _CSEC="" ;; esac
    [ "${#_CSEC}" -le 128 ] || _CSEC=""
    if [ -n "$_CSEC" ]; then
        curl -s -m "$_CT" -H "Authorization: Bearer $_CSEC" "$@" 2>/dev/null
    else
        curl -s -m "$_CT" "$@" 2>/dev/null
    fi
}


# 从 urlencoded body 取参数
# 性能：热路径 — 前端所有请求都是 POST urlencoded，每个 action 至少调一次 P
# 之前每次调用 fork 4 个进程（echo|tr|awk 提取 + sed 解码）
# 现在提取用纯 shell 参数扩展（0 fork，同 _qs_get 手法）；值不含 %/+ 时（数字、
# hex token、action 名等大多数参数）直接输出，完全 0 fork
P() {
    [ -z "$POST_DATA" ] && return
    # 1. 纯 shell 提取 raw 值：urlencoded 值内不会有裸 & / =（都被编码为 %26 / %3D）
    _pd="&${POST_DATA}"
    case "$_pd" in
        *"&$1="*) ;;
        *) return ;;
    esac
    raw=${_pd#*"&$1="}
    raw=${raw%%\&*}
    [ -z "$raw" ] && return
    # 2. 无 %XX 且无 + → 不需要解码，直接输出（0 fork 快路径）
    case "$raw" in
        *%*|*+*) ;;
        *) printf '%s' "$raw"; return ;;
    esac
    # 3. URL decode 用 POSIX shell：+ → 空格，%XX → printf %b 的 \xXX 转义
    #    （BusyBox awk 没 strtonum，不能在 awk 里解码）
    # 先转义 printf 元字符（防 % 误解析）后做替换
    decoded=$(printf '%s' "$raw" | sed 's/+/ /g; s/\\/\\\\/g; s/%\([0-9A-Fa-f][0-9A-Fa-f]\)/\\x\1/g')
    # 我们明确想让 %b 解析 \xXX 转义
    # shellcheck disable=SC2059
    printf '%b' "$decoded"
}

# 0-fork 版 P：把值放进全局 _PV，避免 VAR=$(P key) 命令替换本身的子壳 fork。
# 热轮询端点用（dashboard/traffic/logs/proc_list 等每 3-5s 打一次的路径）。
# 值含 %XX / + 需解码时退回 P（1 fork 罕见路径），语义与 P 完全一致。
P_into() {
    _PV=""
    [ -z "$POST_DATA" ] && return
    _pin="&${POST_DATA}"
    case "$_pin" in
        *"&$1="*) ;;
        *) return ;;
    esac
    _PV=${_pin#*"&$1="}
    _PV=${_PV%%\&*}
    case "$_PV" in
        *%*|*+*) _PV=$(P "$1") ;;
    esac
}

# 输出 JSON 头（idempotent）
out_json() {
    [ "$_JSON_HEADER_SENT" = "1" ] && return
    _JSON_HEADER_SENT=1
    printf 'Content-Type: application/json; charset=utf-8\r\n\r\n'
}

# 输出错误并退出
err() {
    out_json
    # 🔒 jesc 防御：err 调用方有时插值用户输入（如 `err "未知参数: $KEY"`）
    # 若 $1 含 " 或 \ 会破 JSON 让前端 JSON.parse 异常 → 用户看到"加载失败"
    # 通过此处单点防御，所有 err 调用者都不用再单独 escape
    MSG_ESC=$(printf '%s' "$1" | jesc)
    printf '{"ok":false,"error":"%s"}' "$MSG_ESC"
    exit 0
}

# 输出 ok 简短响应
ok() {
    out_json
    if [ -n "$1" ]; then
        MSG_ESC=$(printf '%s' "$1" | jesc)
        printf '{"ok":true,"msg":"%s"}' "$MSG_ESC"
    else
        printf '{"ok":true}'
    fi
}


# R165: 写失败回滚 + 返回非 0 — R164 满盘三姊妹漏掉的站点：busybox ash cat >>
# 在 ENOSPC 下部分写入且 exit 1 原来被无视（真 dispatch 满盘沙箱复现：块断在
# "ipset create wan2_baidu hash:ip fami"，# ===MWAN3_WAN2_BEGIN=== 已落盘而
# ===MWAN3_MACS=== 锚点/END 全缺）。两害：①BEGIN 门从此恒真 — 本函数永不自愈
# （空间释放后也不会），add_mac 持久化恒 err「恢复锚点行…会自动重建」实则永不
# 重建（需 SSH 手删半截块）；②add_domain 路径原来无视返回值照回 ok:true，紧跟
# 的 _fwuser_persist_sync 把半截块镜像进 /data 快照真身 — 重启后 remote-priority
# 把毒块复制回 /etc，ipset create/ShellCrash 旁路开机恢复链永久残缺。失败即
# 回滚（半截块 dd 截回原长 / 新建文件删掉，文件恢复如初，下次调用重试）并
# 返回 1 由调用方诚实 err。heredoc 内容零改动
ensure_wan2_firewall_user_block() {
    [ -f /etc/firewall.user ] || {
        cat > /etc/firewall.user <<'EOF' 2>/dev/null || { rm -f /etc/firewall.user 2>/dev/null; return 1; }
#!/bin/sh
# This file is interpreted as shell script.
# Put your custom iptables rules here.
EOF
    }
    if ! grep -q "^# ===MWAN3_WAN2_BEGIN===" /etc/firewall.user 2>/dev/null; then
        _apw_snap /etc/firewall.user
        cat >> /etc/firewall.user <<'EOF' 2>/dev/null || { _apw_undo; return 1; }

# ===MWAN3_WAN2_BEGIN===
# 自动恢复 wan_2 设备/域名分流状态（开机 / firewall reload 时执行）
ipset create wan2_homepods hash:mac 2>/dev/null
ipset create wan2_baidu hash:ip family inet 2>/dev/null
# ===MWAN3_MACS===

# ShellCrash 旁路：被 mwan3 指定走 WAN2 的设备/域名不再进入代理透明转发
iptables -t nat -C shellcrash -m set --match-set wan2_homepods src -j RETURN 2>/dev/null || \
  iptables -t nat -I shellcrash -m set --match-set wan2_homepods src -j RETURN 2>/dev/null
iptables -t nat -C shellcrash -m set --match-set wan2_baidu dst -j RETURN 2>/dev/null || \
  iptables -t nat -I shellcrash -m set --match-set wan2_baidu dst -j RETURN 2>/dev/null
iptables -t nat -C shellcrash_dns -m set --match-set wan2_homepods src -j RETURN 2>/dev/null || \
  iptables -t nat -I shellcrash_dns -m set --match-set wan2_homepods src -j RETURN 2>/dev/null
# ===MWAN3_WAN2_END===
EOF
        chmod +x /etc/firewall.user 2>/dev/null || true
    fi
    return 0
}


# SWR 后台异步刷新 helper：之前 `( fn > tmp && mv tmp dst ) 2>&1 >/dev/null &` 完全吞错
# → fn 崩溃时不动 cache（旧值永久 stuck）且无任何痕迹，用户看不出来
# 现在：失败 → 删 cache 让下次走同步 fast path 重算 + 错误写 ERROR_LOG
# 用法: swr_refresh <cache_file> <compute_fn_name> <label_for_log>
swr_refresh() {
    _CF=$1; _FN=$2; _LBL=$3
    # 防后台任务堆积：陈旧窗口内多个并发 CGI 都会走到这里，各自 fork 一个
    # 后台刷新（compute 慢时 — 如 wg 探测 2s — 会叠好几个做重复工作）。
    # flock -n 拿不到锁 = 已有刷新在跑，直接退出（wg_lock/ddns_lock 同款，flock 已证可用）
    # R231: 写落盘改经 cat 管道 — 原 `"$_FN" > tmp && mv` 的 && 只看 compute
    # 退出码，而 R163 已实证 busybox awk 在 ENOSPC 下写半截 stdout 仍 exit 0
    # （fflush 返回值不看）：五个以 awk 收尾的 compute（_ddns/_crash_get/
    # _tbd/_ports/_du）在 /tmp 满时产出截断 JSON 却报「成功」，mv（rename
    # 不需新空间恒成功）把毒 JSON 装成缓存真身 — 此后每次 cache-hit 都原样
    # 下发坏 JSON，errors.log 零记录（256KB loopfs 复现：63B 健康缓存被
    # 53248B 半截 JSON 顶掉）。R230 只堵了同步路径（swr_sync_pipe 的 cat
    # 退出码），本函数是同病异步侧漏网。修法：compute 经管道交给 cat 写 tmp
    # （busybox cat full_write 对 ENOSPC 必退非 0 — R191/R230 同依据），
    # compute 自身退出码写 .rc 侧文件补回（管道只回末命令码；rc 文件写失败
    # /丢失一律按失败算 — 满盘下宁可弃刷新）。printf 收尾的 compute
    # （_dash/_cd/_alerts）两版行为一致（内建 printf ENOSPC 退 1，沙箱实证）；
    # 健康路径成功/失败语义与产物逐字节不变。孤儿 tmp/.rc 均匹配既有
    # cron GC §5.3 的 *.tmp.* 300s 规则
    ( exec 9>>"${_CF}.lock" 2>/dev/null
      flock -n 9 || exit 0
      { "$_FN" 2>>/tmp/wan2admin_errors.log; echo $? > "${_CF}.tmp.$$.rc"; } \
        | cat > "${_CF}.tmp.$$" 2>/dev/null \
        && [ "$(cat "${_CF}.tmp.$$.rc" 2>/dev/null)" = "0" ] \
        && mv "${_CF}.tmp.$$" "$_CF" \
        || { rm -f "$_CF" "${_CF}.tmp.$$"; echo "[$(date '+%F %T')] SWR $_LBL async refresh failed" >> /tmp/wan2admin_errors.log; }
      rm -f "${_CF}.tmp.$$.rc"
    ) >/dev/null 2>&1 &
}

# SWR 同步写缓存（cache miss / _force 时走这条）。
# 修复：之前用 `_compute | tee "$CACHE_F"` 直接原地写 —— 两个并发 CGI（双标签页首屏 / 手动刷新
# 撞上普通轮询）会交错写入同一文件，产生撕裂缓存，下个读者 cat 出来就是坏 JSON。
# 改为读 stdin → PID 临时文件 → 原子 mv，并把结果同时输出给本次客户端（替代 tee）。
# 用法: <compute> | swr_sync_pipe <cache_file>
swr_sync_pipe() {
    _SC=$1
    # R230: cat 退出码原来无人看（R163/R227/R229 ENOSPC 假成功家族在 SWR 层的
    # 漏网）— /tmp（tmpfs）满时 cat 半截写入且退非 0，下方 -s 门只验「非空」
    # 即放行 mv（rename 不需新空间，满盘下恒成功）：截断 JSON 落成缓存真身，
    # 本次响应 cat 出去的就是坏 JSON，且七个最热轮询端点（dashboard 5s/
    # conn_dist/ddns/crash/tbd/ports/alerts）此后每次 cache-hit 都原样下发毒
    # 缓存 — 空间释放后也要等 TTL 过期 + 后台刷新成功才自愈（256KB loopfs
    # 沙箱复现：200KB JSON 截成 40960B 照样进缓存，JSON.parse 必炸）。
    # 写失败即弃 tmp 不落缓存、本次回空（前端 api() 走「响应为空，请稍后重试」
    # 诚实报错），并与 swr_refresh 失败路径同款记 ERROR_LOG；-s 空输出负缓存
    # 语义与成功路径行为逐字节不变
    if ! cat > "${_SC}.tmp.$$" 2>/dev/null; then
        rm -f "${_SC}.tmp.$$" 2>/dev/null
        echo "[$(date '+%F %T')] SWR sync write failed (disk full?): $_SC" >> /tmp/wan2admin_errors.log 2>/dev/null
        return 0
    fi
    if [ -s "${_SC}.tmp.$$" ]; then
        mv "${_SC}.tmp.$$" "$_SC" 2>/dev/null && cat "$_SC" || { rm -f "${_SC}.tmp.$$"; }
    else
        # 空输出（计算失败）：不污染缓存，原样回空给客户端
        rm -f "${_SC}.tmp.$$"
    fi
}

# 连接表快照。直接 awk /proc/net/nf_conntrack 会在读完整段期间占着
# conntrack 锁，流量页三个端点一起刷新时等于三次堵住转发。
# 这里最多每 2 秒 cat 一份到 tmpfs（单飞），计算改读普通文件。
# 只在缓存未命中 / 后台刷新里调用，热路径秒返不进这里。
# 放在快速分发 exit 之前：traffic_by_device / traffic_top_ports /
# traffic_alerts 都在快速分发段里调用它，定义必须早于那些段。
# 单飞锁用 flock -n（非阻塞）：抢不到锁说明已有刷新在跑，回陈旧快照 / 空，
# cat conntrack 只几毫秒、丢一拍下一请求即补。
# shortcut: 原 maindir 用 flock -w 2（等锁 2 秒）；busybox flock 并非都带 -w，
# 改 -n 两处 busybox 都支持。若将来要让并发读者等刷新完再拿新快照，再换回带
# 超时的等待锁（且确认目标 busybox 支持 -w）。
_ct_snap_path() {
    _snap="$CACHE_DIR/nf_conntrack.snap"
    _ct_age=9999
    if [ -s "$_snap" ]; then
        _ct_mt=$(date -r "$_snap" +%s 2>/dev/null || echo 0)
        _ct_age=$((_NOW - ${_ct_mt:-0}))
    fi
    if [ -s "$_snap" ] && [ "$_ct_age" -ge 0 ] && [ "$_ct_age" -lt 2 ]; then
        echo "$_snap"
        return
    fi
    exec 8>>/tmp/wan2admin_ct.lock 2>/dev/null
    if ! flock -n 8 2>/dev/null; then
        if [ -s "$_snap" ]; then echo "$_snap"; else echo /dev/null; fi
        return
    fi
    if [ -s "$_snap" ]; then
        _ct_mt=$(date -r "$_snap" +%s 2>/dev/null || echo 0)
        _ct_age=$((_NOW - ${_ct_mt:-0}))
        if [ "$_ct_age" -ge 0 ] && [ "$_ct_age" -lt 2 ]; then
            flock -u 8 2>/dev/null
            echo "$_snap"
            return
        fi
    fi
    if [ -r /proc/net/nf_conntrack ]; then
        cat /proc/net/nf_conntrack > "${_snap}.tmp.$$" 2>/dev/null \
            && mv "${_snap}.tmp.$$" "$_snap" \
            || rm -f "${_snap}.tmp.$$"
    fi
    flock -u 8 2>/dev/null
    if [ -s "$_snap" ]; then echo "$_snap"; else echo /dev/null; fi
}


# ---------- 并发锁 helpers ----------
# WG 配置串行化：append / awk read-modify-write 并发会丢失或撕裂数据
# 调用一次后整个 CGI 进程结束时 FD 自动释放（不必显式 unlock）
wg_lock() {
    exec 8>>/tmp/wan2admin_wg0.lock 2>/dev/null
    flock -w 5 8 2>/dev/null || err "WG 配置正被其他操作修改，请稍后重试"
}

# DDNS 配置串行化：awk read-rewrite 并发会互相 mv 撞
ddns_lock() {
    exec 7>>/tmp/wan2admin_ddns.lock 2>/dev/null
    flock -w 5 7 2>/dev/null || err "DDNS 配置正被其他操作修改，请稍后重试"
}

# R121: mwan3 分流持久化文件串行化 — /etc/firewall.user 的 grep+sed -i 与
# /etc/dnsmasq.d/wan2_baidu.conf 的 sed -i 都是读改写：并发时 sed -i 各自
# 从同一旧快照生成新文件、后 rename 者胜，先落盘的更新整条丢失（沙箱
# 10 并发 add_mac 实测只落 9 条，全部照回 ok:true；运行时 ipset 不受影响
# 但重启后丢的那条不再恢复）。ensure_wan2_firewall_user_block 的
# grep+append 同窗口（并发可双写 BEGIN 块）。与 wg_lock/ddns_lock 同款
fwuser_lock() {
    exec 6>>/tmp/wan2admin_fwuser.lock 2>/dev/null
    flock -w 5 6 2>/dev/null || err "分流持久化配置正被其他操作修改，请稍后重试"
}

# R126: 分流绑定真身回写 — 本机 /etc 是 ramfs（optimize README 铁则：重启后
# /etc 修改除 /etc/config、/etc/crontabs 外全部还原），开机时 auto_start 里的
# /data/usr/optimize/mwan3-remote-priority.sh 会把 /data 快照 cp 回
# /etc/firewall.user。面板此前只写 /etc 运行时副本：save=1 添加的 MAC 绑定
# 下次重启被旧快照整体盖掉（沙箱重放开机序列复现 — ok:true 保存的绑定静默
# 消失）；del_mac 删掉的行也会在重启后从旧快照里复活。写完运行时后把全文件
# 镜像回快照真身即闭环；快照不存在（未部署 optimize 基建）时保持原行为不新建。
# 只在低频写路径跑（cmp 相同即零写入，不磨闪存）。调用方须持 fwuser_lock。
_fwuser_persist_sync() {
    _PFW=/data/usr/optimize/firewall.user.remote-priority
    [ -f "$_PFW" ] || return 0
    cmp -s /etc/firewall.user "$_PFW" 2>/dev/null && return 0
    # R128: 裸 cp 是 O_TRUNC 原地重写 — 断电/OOM-panic（本机 vm.panic_on_oom=2，
    # 意外重启在审计史里多次出现）击中截断窗口会把快照真身**永久**留空：此后
    # 每次开机 remote-priority 把空文件盖上 /etc/firewall.user（自定义规则全灭；
    # ===MWAN3_MACS=== 锚点消失后 add_mac 的 sed /a 静默不再持久化却照回 ok）。
    # tmp+mv 同目录 rename 原子替换（journaled FS 断电原子），最坏留旧内容；
    # cat 半途失败/被 kill 的孤儿 tmp 由 cron GC >1 天清（known_devices 同族）
    cat /etc/firewall.user > "${_PFW}.tmp.$$" 2>/dev/null && \
        mv "${_PFW}.tmp.$$" "$_PFW" 2>/dev/null || rm -f "${_PFW}.tmp.$$" 2>/dev/null
    return 0
}




# ---------- 读取请求 ----------

# 性能优化：先从 QUERY_STRING 快速提取 action，再决定是否读 POST body
# 大多数 GET 请求（dashboard/traffic_snapshot 等高频轮询）可以完全跳过 POST 解析
# Round 103：原 _qs_get 函数全文件只有这一个调用方，而 ACTION=$(_qs_get …) 的
# 命令替换本身要 fork 一个子壳（每请求 1 fork）→ 内联直取（真 0 fork）
ACTION=""
_qs="&${QUERY_STRING}&"
case "$_qs" in
    *"&action="*)
        ACTION=${_qs#*"&action="}
        ACTION=${ACTION%%&*}
        ;;
esac

# 读 POST body（仅 POST 请求且有 body 时）
POST_DATA=""
if [ "$REQUEST_METHOD" = "POST" ] && [ "${CONTENT_LENGTH:-0}" -gt 0 ]; then
    # 🛡 上限 256KB：全端点合法 body 都是 KB 级（最大 wg 导入也只传 pubkey+ip）。
    # body 在鉴权之前整段读进 shell 变量 —— 无上限时 LAN 任意客户端（无需登录）
    # 一个超大 POST 就能把路由器内存吃穿（OOM 面）。1 个内建 test，热路径 0 开销
    [ "$CONTENT_LENGTH" -gt 262144 ] && err "body 过大"
    # 性能：head -c 一次大块读（本机 BusyBox 有 -c，login token 生成已在用）
    # 之前 dd bs=1 是每字节一个 read syscall — 100 字节 body 就是 100 次 read
    POST_DATA=$(head -c "$CONTENT_LENGTH" 2>/dev/null)
    # R156: 截断 POST 半应用守卫 — 客户端上传中途断连/abort（前端 15s
    # AbortController、切页、弱网都是真实来源）时 uhttpd 提前关 CGI stdin，
    # head -c 对提前 EOF 静默返回短 body（rc=0），解析照常进行：值的「合法
    # 前缀」被当完整值应用 + 其后参数整个丢失回落默认。沙箱真 dispatch 复现：
    # wg_add_peer ip=10.10.0.51%2F32 截在 10.10.0.5 → 照加错 IP peer 且
    # mode=full/psk=1 全丢（发放 split 无 PSK 错配置仍 ok:true）；crash_sub_del
    # name 截成前缀可删中别的订阅同族。面板合法 body 是 URLSearchParams 产出
    # 的纯可打印 ASCII（字节==字符，unicode/byte 两种 ash ${#} 语义下都成立）
    # → 长度不等即必截断，err before dispatch（0 fork 快路径）。含非可打印
    # ASCII 字节（手工 curl 裸 UTF-8 等）时 unicode 版 ash 的 ${#} 数字符
    # 不可与字节数比对 → 跳过守卫维持旧行为，不误拒
    if [ "${#POST_DATA}" -ne "$CONTENT_LENGTH" ]; then
        case "$POST_DATA" in
            *[!" "-"~"]*) ;;
            *) err "POST body 不完整（收到 ${#POST_DATA}/${CONTENT_LENGTH} 字节，连接中断？）— 未应用任何改动" ;;
        esac
    fi
    # POST 优先：如果 POST body 里有 action，覆盖 GET 的
    # 性能：纯 shell 参数扩展替代 printf|awk 管道（每个 POST 请求省 2 fork）
    # urlencoded 值内不会有裸 & / =（都被编码），提取语义与原 awk 完全一致
    case "&$POST_DATA" in
        *"&action="*)
            _post_action="&$POST_DATA"
            _post_action=${_post_action#*"&action="}
            _post_action=${_post_action%%\&*}
            [ -n "$_post_action" ] && ACTION="$_post_action"
            ;;
    esac
fi

ACTION="${ACTION:-_none}"

# ---------- 鉴权 ----------

TOKEN_DIR="/tmp/wan2admin_tokens"
# 懒创建：只在需要时（首次 login）创建
if [ "$ACTION" = "login" ] && [ ! -d "$TOKEN_DIR" ]; then
    mkdir -p "$TOKEN_DIR"
    chmod 700 "$TOKEN_DIR"
fi
# Token GC 完全交给 cron（/data/usr/bin/wan2admin-cron.sh 5 分钟跑一次，按 mtime > 4h 删）
# 之前这里用 `find -mmin +240` — BusyBox find 默认不带 -mmin（项目祖训），CGI 上始终是 no-op
# 删除省一个 RANDOM + 一个 [ -d ] 测试（每请求都跑）+ 避免误以为 GC 在 CGI 里发生

# extract_token() 已删（Round 103）：唯一调用方 logout 直接复用鉴权块设好的 $TOKEN

# 任务 105 的 cron CLI 入口标记：仅本机 cron 以 `api.sh --shellcrash-provider-refresh`
# 触发时置 1（$1 不经 HTTP 传入；REQUEST_METHOD/GATEWAY_INTERFACE 对所有 CGI 请求
# 由 web server 置位，LAN 客户端无法伪造此模式）。置 1 时下方鉴权块跳过 token 校验，
# 真正的刷新在快速分发 exit 之后、函数定义齐备处执行（见 _crash_refresh_providers 一段）。
_CRASH_REFRESH_CLI=0
if [ "${1:-}" = --shellcrash-provider-refresh ] && [ -z "${REQUEST_METHOD:-}${GATEWAY_INTERFACE:-}" ]; then
    _CRASH_REFRESH_CLI=1
fi

# 不需鉴权的 action
case "$ACTION" in
    login|ping) ;;
    *)
        # 任务 105 cron CLI 入口跳过 token 鉴权（标记在本 case 前置位，HTTP 不可伪造）
        if [ "$_CRASH_REFRESH_CLI" = 1 ]; then :; else
        # 性能：内联参数扩展取 token（0 fork）— TOKEN=$(extract_token) 的
        # 命令替换本身就要 fork 一个子壳，每个鉴权请求都省 1 fork
        TOKEN=""
        case "${HTTP_AUTHORIZATION:-}" in
            "Bearer "*) TOKEN=${HTTP_AUTHORIZATION#"Bearer "} ;;
        esac
        if [ -z "$TOKEN" ] || ! _is_hex_token "$TOKEN"; then
            out_json
            printf '{"ok":false,"error":"未登录","code":401}'
            exit 0
        fi
        if [ ! -f "$TOKEN_DIR/$TOKEN" ]; then
            out_json
            printf '{"ok":false,"error":"会话过期","code":401}'
            exit 0
        fi
        # 续期：`: >` 0-fork 刷 mtime（touch 是 fork+exec，每个鉴权请求都付一次）。
        # token 文件本来就是空的（login 只 touch 不写内容），O_TRUNC 截断无损；
        # Linux 对已空文件的 O_TRUNC 也会刷新 mtime/ctime（busybox ash 实测过）。
        # 已知取舍：`:` 是特殊内建，重定向失败（/tmp 只读）会直接退出 CGI —
        # 与既有 wg_lock/ddns_lock 的 exec 9>> 同语义，/tmp 不可写时面板本身已不可用。
        : > "$TOKEN_DIR/$TOKEN"
        fi
        ;;
esac

# ---------- 系统信息收集（带缓存）----------

CACHE_DIR="/tmp/wan2admin_cache"
# 性能：目录存在时跳过 mkdir fork（稳态下每请求省 1 fork；[ -d ] 是内建）
[ -d "$CACHE_DIR" ] || mkdir -p "$CACHE_DIR"

# 性能：预计算当前时间戳（整个 CGI 生命周期内只调一次 date）
_NOW=$(date +%s)


# （_swr_check 内联检查 helper 已删 — 从未被调用的死代码，各 SWR 端点
#   都是自己内联 [ -f ] + date -r 检查；R91 死代码清理原则）




# ---------- 热路径快速分发（R311）----------
# 为什么有两段 case：busybox ash 执行一条顶层复合命令前要先把它整条解析完。
# 主 case 有 ~100 个分支、三百多 KB，原来每个请求（哪怕只是 ping）都要把整段
# 主 case 解析一遍才开始跑，前端 3-5s 一次的轮询请求大部分 shell CPU 花在解析
# 永远不会执行的分支上。把前端轮询的热路径分支挪到这段小 case：命中即以该分支
# 的退出码结束脚本，主 case 根本不会被读入解析；未命中（_FAST_HIT=0）才落到主 case，
# 未知 action 照旧由主 case 的 *) 兜底。
# 规则：被前端 Poller 定时轮询的 handler（及 ping）放这里，其余一律放主 case。
# 放进来的分支只能依赖本行之前定义的函数/变量（不能用主 case 里其它分支定义的东西），
# 分支文本与原主 case 中逐字节一致（只是挪位置）。当前成员与轮询来源（frontend/app.js）：
#   ping（自动登录检查）· traffic_snapshot（仪表盘 5s + 流量页 3s）· traffic_alerts /
#   traffic_by_device / traffic_top_ports（流量页 3s）· traffic_history（流量页 6s）·
#   logs（日志流 3s）· proc_list（进程实时 3s）
# R311 续：这段小 case 也按分支切开，每个分支一条独立的顶层 case（胶水同下方主 case 切段）。
# 命中第 k 个分支只需解析前 k 段：流量页的 traffic_* 不必再解析排在最后、最大的 proc_list。
# 分支一个没挪、顺序不变；每段末尾那行 *) _FAST_HIT=0 只能是本段最后一个分支。
_FAST_HIT=1
case "$ACTION" in

ping)
    out_json
    # R113: ping 免鉴权，但前端自动登录检查拿它验 token — 恒真假检查（陈旧
    # token 照样进应用，首个模块请求 401 才整页 reload 回登录屏）。报告 token
    # 实际有效性（与鉴权块同逻辑，纯内建 0 fork；只读不刷 mtime — 续期语义
    # 留给真正的鉴权请求）。对未认证调用方无新信息泄露：任何鉴权端点的
    # 401/200 本就构成同样的 token 有效性 oracle
    _PT=""
    case "${HTTP_AUTHORIZATION:-}" in "Bearer "*) _PT=${HTTP_AUTHORIZATION#"Bearer "} ;; esac
    if [ -n "$_PT" ] && _is_hex_token "$_PT" && [ -f "$TOKEN_DIR/$_PT" ]; then
        printf '{"ok":true,"authed":true}'
    else
        printf '{"ok":true,"authed":false}'
    fi
    ;;

*) _FAST_HIT=0 ;;
esac; _FAST_RC=$?; [ "$_FAST_HIT" = 1 ] && exit "$_FAST_RC"
_FAST_HIT=1
case "$ACTION" in

# ============ 日志 ============
# 性能：logs 是热路径（流式模式每 3s 打一次）。原实现 dmesg|（grep）|tail 存 $L、
# 可选 echo|grep 过滤、再 echo|jesc（syslog 每次 ≈ 5-6 fork + 200 行文本过 3 层
# shell 变量拷贝）→ 现在源预过滤 + 环形 tail + 用户过滤 + JSON 转义全并入
# 单 awk 流式直出（dmesg 路径固定 2 fork，文件路径固定 1 fork）。
# 安全：GREP 用户输入 — 走 ENVIRON 传入（-v 会解释反斜杠转义），awk 内
# index() 严格字面匹配（等价原 grep -iF），防注入 + 防 regex 报错。
logs)
    P_into src;  SRC=$_PV
    P_into grep; GREP=$_PV
    out_json
    PRE=""; N=100; FILE=""
    case "$SRC" in
        syslog)  N=200 ;;
        # R222: 三个服务源原来都在 grep dmesg（内核环形缓冲）— 本机无 logread
        # （syslog-ng 方案没有 logd，audit-20260813-perf 实录），用户态守护进程
        # 日志走 /dev/log → syslog-ng → /tmp/messages（mwan3track 经 logger、
        # pppd 经 daemon facility；audit-20260813-network「syslog 中 mwan3track
        # 安静无刷屏」与 -drill 的 PPPoE 拨号时间线均取证于该文件），而
        # wireguard-go 是用户态实现（本机根本没有内核 wireguard 模块 — 这正是
        # 用 wireguard-go 的原因），stdout/stderr 被 up.sh 定向到 /tmp/wg-up.log
        # — 三路日志都永远不进内核环形缓冲：日志页选 mwan3/PPPoE/WireGuard
        # 恒渲染 "(无内容)"，failover/拨号/隧道事件明明都躺在 /tmp 里。改读
        # 真实源文件（_LOG_AWK 的 pre 过滤/环形 tail/用户 grep/R104 控制字符
        # 清洗对文件源同样生效；/tmp/messages 含 kernel 源，是 dmesg 内容的
        # 超集不丢行）；源文件缺席（部署差异/syslog-ng 停写）回落原 dmesg
        # 路径 — 行为逐字节不变
        mwan3)   PRE="mwan3";     [ -r /tmp/messages ] && FILE=/tmp/messages ;;
        pppoe)   PRE="ppp|pppoe"; [ -r /tmp/messages ] && FILE=/tmp/messages ;;
        # wg-up.log 整文件都是 WG 的（up.sh log() 行 + wireguard-go 输出），
        # 行内容不含 "wireguard" 字样 — 文件源时清空 PRE 展示整个 tail
        wg)      PRE="wireguard"; [ -r /tmp/wg-up.log ] && { FILE=/tmp/wg-up.log; PRE=""; } ;;
        # 面板自身的日志（cron 写入 — sys_health 已能看到 cron_age，但拿不到具体错误）
        panel-err)
            FILE=/tmp/wan2admin_errors.log; N=200
            if [ ! -f "$FILE" ]; then
                printf '{"log":"(暂无面板错误日志 — cron 跑顺利就不会写)"}'
                exit 0
            fi
            ;;
        # 面板触发的告警历史（更友好的格式见【告警】卡片，这里看原始流）
        panel-alert)
            FILE=/tmp/wan2admin_alerts.log; N=100
            if [ ! -f "$FILE" ]; then
                printf '{"log":"(暂无告警 — 第一次设备介入 / WAN IP 变化 / 高连接数 才会写)"}'
                exit 0
            fi
            ;;
        *)
            printf '{"log":"未知日志源"}'
            exit 0
            ;;
    esac
    _LOGFLT="$GREP"; export _LOGFLT
    _LOG_AWK='
        BEGIN { flt = tolower(ENVIRON["_LOGFLT"]) }
        {
            if (pre != "" && tolower($0) !~ pre) next
            ring[c % n] = $0; c++
        }
        END {
            start = (c > n) ? c - n : 0
            for (i = start; i < c; i++) {
                line = ring[i % n]
                if (flt != "" && index(tolower(line), flt) == 0) continue
                gsub(/\\/, "\\\\", line); gsub(/"/, "\\\"", line)
                gsub(/\r/, "\\r", line); gsub(/\t/, "\\t", line)
                # R104: 裸控制字符（dmesg 可能带 ESC 等）会让 JSON.parse 挂 → ?
                gsub(/[\001-\010\013\014\016-\037]/, "?", line)
                if (out) printf "\\n"
                printf "%s", line
                out = 1
            }
        }'
    printf '{"log":"'
    if [ -n "$FILE" ]; then
        awk -v pre="$PRE" -v n="$N" "$_LOG_AWK" "$FILE" 2>/dev/null
    else
        dmesg 2>/dev/null | awk -v pre="$PRE" -v n="$N" "$_LOG_AWK"
    fi
    printf '"}'
    ;;

*) _FAST_HIT=0 ;;
esac; _FAST_RC=$?; [ "$_FAST_HIT" = 1 ] && exit "$_FAST_RC"
_FAST_HIT=1
case "$ACTION" in

traffic_snapshot)
    out_json
    HISTORY_DIR=/tmp/wan2admin_traffic
    # 只有 record=1 才写历史（traffic 模块才传，dashboard 不传）
    P_into record; RECORD=$_PV   # 0-fork（traffic 3s + dashboard 5s 双轮询热路径）
    # 性能：目录存在时跳过 mkdir fork（traffic 页 3s 轮询稳态下每次省 1 fork）
    [ "$RECORD" = "1" ] && [ ! -d "$HISTORY_DIR" ] && mkdir -p "$HISTORY_DIR"
    # 性能：单次 awk 读取所有接口的 /sys 文件（替代 per-interface 2×cat = 8 forks）
    # 同时处理历史记录写入（如果 record=1）
    awk -v now="$_NOW" -v record="$RECORD" -v hdir="$HISTORY_DIR" '
        BEGIN {
            n = split("pppoe-wan pppoe-wan_2 br-lan wg0", ifcs, " ")
            first = 1
            printf "{\"ts\":%d,\"ifaces\":[", now
        }
        END {
            for (i = 1; i <= n; i++) {
                ifc = ifcs[i]
                base = "/sys/class/net/" ifc
                rx_f = base "/statistics/rx_bytes"
                tx_f = base "/statistics/tx_bytes"
                # 尝试读取（接口不存在则跳过）
                if ((getline rx < rx_f) <= 0) { close(rx_f); continue }
                close(rx_f)
                if ((getline tx < tx_f) <= 0) { close(tx_f); continue }
                close(tx_f)
                if (!first) printf ","
                first = 0
                printf "{\"name\":\"%s\",\"rx\":%s,\"tx\":%s}", ifc, rx, tx
                # 写历史
                if (record == "1") {
                    csv = hdir "/" ifc ".csv"
                    printf "%d %s %s\n", now, rx, tx >> csv
                    close(csv)
                }
            }
            printf "]}"
        }
    ' /dev/null
    # 历史文件截断已挪到 cron GC（wan2admin-cron.sh 每 5 分钟）——
    # 原来这里每次 record=1 轮询（3s 一次）都要 4×wc 检查 + 偶发 tail/mv，
    # 稳态每次约 8 个 fork；追加速率仅 20 行/分钟/接口，cron 5 分钟截一次
    # 上限从 750 浮动到最高 ~850 行（约 25KB tmpfs），完全可接受
    ;;

*) _FAST_HIT=0 ;;
esac; _FAST_RC=$?; [ "$_FAST_HIT" = 1 ] && exit "$_FAST_RC"
_FAST_HIT=1
case "$ACTION" in

traffic_history)
    out_json
    P_into iface; IFACE=$_PV   # 0-fork（图表 6s 轮询）
    [ -z "$IFACE" ] && IFACE="pppoe-wan"
    # 验证接口名只能是几个允许的
    case "$IFACE" in pppoe-wan|pppoe-wan_2|br-lan|wg0) ;; *) IFACE=pppoe-wan ;; esac
    HISTORY_DIR=/tmp/wan2admin_traffic
    FILE="$HISTORY_DIR/${IFACE}.csv"
    POINTS=""
    if [ -f "$FILE" ]; then
        # 计算速率：(rx_n - rx_{n-1}) / (ts_n - ts_{n-1})
        # 性能：first 标志在 awk 内部处理头部逗号（去掉尾随 sed，6s 轮询每次省 1 fork）
        # R136: 撕裂行收口（ENOSPC 半行写 + 下一轮 O_APPEND 粘连，沙箱复现）—
        # ① 拼接行「两计数器粘成一个 ~1e20 字段」让速率破 2^31，busybox awk
        #   printf %d 回绕直出 rx_bps:-2147483648（<0 归零守卫在 printf 之前
        #   拦不住回绕 — R125「家宽速率 < 2^31」前提对撕裂字段不成立）；
        # ② 坏行还污染 prev_*，相邻正常样本的速率跟着静默算错。
        # 修法：非「3 个纯数字字段」整行跳过且不碰 prev_*（下一好行跨坏行按
        # 实际 dt 算平均速率仍正确）；中断截断的计数器可仍是 3 个纯数字字段
        # （尾数被截），补 ≥2^31 封顶归 0 — 千兆口物理上限 ~1.25e8 B/s，破
        # 2^31（17 Gbps）必为坏数据，与负 delta（计数器重置）归 0 同语义；
        # printf 顺带 %.0f（R125/R128 awk 大整数家族）。健康 CSV 输出逐字节不变。
        # R185: R136 值域门只护住了速率，ts 本身裸奔 — 撕裂断在 ts 数字前缀
        # （无空格，真 ENOSPC 沙箱逐字节复现：恰写 10 字节 "1756199393" 后
        # rc=0 中断）+ 下一轮 O_APPEND 粘连出 NF=3 全数字、$1 为 20 位的行：
        # 速率被 2^31 门归 0，但 {"ts":1.75e19} 照样发给前端 — 该点在前端
        # ts>=cutoff 过滤下任何 range 档永远保留（直到 ~30 分钟后被 cron GC
        # tail -600 转出），毒点为最新点时整图 X 轴塌缩成 padL 处一条垂直线
        # 且时间轴标签 "Invalid Date"（1.75e22 ms 超 Date 上限），退居中段后
        # x≈3.6e18px 的射线横贯折线+面积填充。NF==3 门下粘连幸存形态唯有
        # 「ts 前缀(≥1 位)+完整 10 位新 ts」→ $1 恒 ≥11 位；epoch 到 2286 年
        # 都 ≤10 位（R146 alerts 粘连同判据）→ length($1)>10 精确闭合零误伤
        POINTS=$(awk '
        NF != 3 || length($1) > 10 || $1 ~ /[^0-9]/ || $2 ~ /[^0-9]/ || $3 ~ /[^0-9]/ { next }
        prev_ts != "" {
            dt=$1-prev_ts
            if (dt>0) {
                rxr=int(($2-prev_rx)/dt); if(rxr<0 || rxr>2147483647) rxr=0
                txr=int(($3-prev_tx)/dt); if(txr<0 || txr>2147483647) txr=0
                if (out++) printf ","
                printf "{\"ts\":%.0f,\"rx_bps\":%.0f,\"tx_bps\":%.0f}", $1, rxr, txr
            }
        }
        { prev_ts=$1; prev_rx=$2; prev_tx=$3 }' "$FILE")
    fi
    printf '{"iface":"%s","points":[%s]}' "$IFACE" "$POINTS"
    ;;

*) _FAST_HIT=0 ;;
esac; _FAST_RC=$?; [ "$_FAST_HIT" = 1 ] && exit "$_FAST_RC"
_FAST_HIT=1
case "$ACTION" in

traffic_by_device)
    out_json
    # SWR：永远秒返缓存，设备 Top 不需要跟速率同频扫描 conntrack。
    CACHE_F="$CACHE_DIR/traffic_by_device.json"
    P_into _force; FORCE=$_PV   # 0-fork（原 $(P _force) 每次多 1 个子壳）
    _tbd_compute() {
        # 性能：原版 per-device 2 个 grep + 1 个 awk + 2 个 echo = 5+ forks × 20 设备 = ~500ms
        # 现在：一遍 awk 完成 conntrack 解析 + dhcp.leases join + JSON 输出 → ~30ms
        # R122: leases 缺席时 busybox awk 打不开首个文件直接 fatal — conntrack
        # 还没读就死了，明明有流量数据整页却退化成空列表（沙箱复现）。
        # devices_list/ip_connections 同款 [ -r ] || /dev/null 降级：
        # 设备照列，只是缺主机名/MAC join
        _LEASES=/tmp/dhcp.leases;     [ -r "$_LEASES" ] || _LEASES=/dev/null
        _CTF=$(_ct_snap_path)
        awk '
        # 第一遍读 dhcp.leases，建 mac/host 映射
        FILENAME ~ /dhcp\.leases$/ {
            ip = $3; mac = $2; host = $4
            if (host == "*") host = ""
            # MAC 白名单
            if (mac !~ /^[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}$/) mac = ""
            # HOST 严格清洗 — DHCP 客户端可控字段
            gsub(/[^a-zA-Z0-9._-]/, "", host)
            if (length(host) > 63) host = substr(host, 1, 63)
            macs[ip] = mac
            hosts[ip] = host
            next
        }
        # 第二遍读 conntrack，统计每个内网 src IP 的连接数 + 字节
        /ESTABLISHED|SYN_SENT/ {
            ip = ""; bytes = 0
            for (i = 1; i <= NF; i++) {
                if ($i ~ /^src=(192\.168\.|10\.|172\.(1[6-9]|2[0-9]|3[01])\.)/) { split($i, a, "="); ip = a[2] }
                else if ($i ~ /^bytes=/) { split($i, a, "="); bytes += a[2] }
            }
            if (ip) { n[ip]++; b[ip] += bytes }
        }
        END {
            # 输出 ip count bytes mac host，按 bytes desc — 后续 sort + head
            # R105: 空 mac/host 用 "-" 占位 — 原来直接留空，mac 空 + host 非空时
            # 第二个 awk 按空白分词会把 host 顶进 mac 列（$4 错位）
            # R125: 排序键 %010d → %.0f — busybox awk printf %d 是 32 位截断，
            # 累计字节 ≥2^31（单设备 2GB，一次大下载/NAS 同步即到）吐
            # -2147483648：最热设备被 sort -rn 排到最底、忙网直接掉出 top-20，
            # 且前端字节列显示负数（沙箱复现）。awk 内部累加是 double
            # （2^53 ≈ 9PB 内精确），%.0f 全量保真；sort -rn 按数值比较，
            # 补零本非必需 — 去掉补零也从根上消除了 R122 前导零八进制隐患
            for (ip in n) printf "%.0f %s %d %s %s\n", b[ip], ip, n[ip], \
                (macs[ip] == "" ? "-" : macs[ip]), (hosts[ip] == "" ? "-" : hosts[ip])
        }
    ' "$_LEASES" "$_CTF" 2>/dev/null \
    | sort -rn | head -20 \
    | awk '
        BEGIN { ORS=""; printf "{\"devices\":[" }
        {
            if (NR > 1) printf ","
            # R125: $1 已无前导零（上游 %.0f），R122 的剥零转数解法随根因一并
            # 退役；"bytes":%d 同步换 %.0f — 不然 ≥2^31 在这里再截一次
            bytes = $1 + 0; ip = $2; conn = $3; mac = ($4 == "-" ? "" : $4); host = ($5 == "-" ? "" : $5)
            printf "{\"ip\":\"%s\",\"mac\":\"%s\",\"hostname\":\"%s\",\"connections\":%d,\"bytes\":%.0f}", \
                ip, mac, host, conn, bytes
        }
        END { print "]}" }
    '
    }
    if [ -f "$CACHE_F" ] && [ "$FORCE" != "1" ]; then
        AGE=$((_NOW - $(date -r "$CACHE_F" +%s 2>/dev/null || echo 0)))
        cat "$CACHE_F"
        if [ "$AGE" -gt 10 ]; then
            swr_refresh "$CACHE_F" _tbd_compute "traffic_by_device"
        fi
        exit 0
    fi
    _tbd_compute | swr_sync_pipe "$CACHE_F"
    ;;

*) _FAST_HIT=0 ;;
esac; _FAST_RC=$?; [ "$_FAST_HIT" = 1 ] && exit "$_FAST_RC"
_FAST_HIT=1
case "$ACTION" in

traffic_top_ports)
    out_json
    CACHE_F="$CACHE_DIR/traffic_top_ports.json"
    P_into _force; FORCE=$_PV   # 0-fork（原 $(P _force) 每次多 1 个子壳）
    _ports_compute() {
    # 性能：单次 awk 完成 conntrack 解析 + 端口名映射 + JSON 输出（替代 while-read 循环 15×case）
    # R118: 只取每行首个 dport=（原始方向）— conntrack 每行有两个 dport=
    # （原始 + 应答向），应答向 dport 是发起方的临时源端口（出站=LAN 客户端
    # 随机高位口、入站 DNAT=远端随机口），全是逐连接唯一的 count-1 噪声：
    # 服务端口不足 15 个时"热门端口"下半表被 51234 一类随机口填满
    # （沙箱 fixture 复现：3 条流出 443/7777 + 3 个应答向临时口）。
    # 同文件 ip_connections 一直用 qdone 标志只数首个 dport — 口径对齐。
    # R140: port < 65535 差一 — 65535 是合法端口（本文件共享端口校验即
    # -le 65535，ip_connections 的 dport 桶也照计 65535），到它的连接被
    # 静默漏计：同页钻取视图有、热门端口表永远没有，口径自相矛盾
    # （沙箱 fixture 复现：2 条 dport=65535 流 0 计数）。改 <=
    awk '
        /ESTABLISHED/ {
            if (split($0, fields, "dport=") >= 2) {
                split(fields[2], a, " ")
                port = a[1] + 0
                if (port > 0 && port <= 65535) p[port]++
            }
        }
        END {
            # 排序：把 count 和 port 输出，外部 sort
            for (port in p) printf "%d %d\n", p[port], port
        }
    ' "$(_ct_snap_path)" 2>/dev/null | sort -rn | head -15 | awk '
        BEGIN { ORS=""; printf "{\"ports\":[" }
        {
            count = $1; port = $2
            # 端口名映射
            svc = ""
            if (port == 80) svc = "HTTP"
            else if (port == 443) svc = "HTTPS"
            else if (port == 22) svc = "SSH"
            else if (port == 53) svc = "DNS"
            else if (port == 5223) svc = "iCloud Push"
            else if (port == 5228) svc = "GCM/Google"
            else if (port >= 3478 && port <= 3482) svc = "STUN/HKSV"
            else if (port >= 6881 && port <= 6889) svc = "BitTorrent"
            else if (port >= 30000 && port <= 30009) svc = "P2P预留"
            if (NR > 1) printf ","
            printf "{\"port\":%d,\"count\":%d,\"service\":\"%s\"}", port, count, svc
        }
        END { printf "]}" }
    '
    }
    if [ -f "$CACHE_F" ] && [ "$FORCE" != "1" ]; then
        AGE=$((_NOW - $(date -r "$CACHE_F" +%s 2>/dev/null || echo 0)))
        cat "$CACHE_F"
        if [ "$AGE" -gt 10 ]; then
            swr_refresh "$CACHE_F" _ports_compute "traffic_top_ports"
        fi
        exit 0
    fi
    _ports_compute | swr_sync_pipe "$CACHE_F"
    ;;

*) _FAST_HIT=0 ;;
esac; _FAST_RC=$?; [ "$_FAST_HIT" = 1 ] && exit "$_FAST_RC"
_FAST_HIT=1
case "$ACTION" in

traffic_alerts)
    out_json
    # R105 性能：SWR 10s — traffic 页 3s 轮询，原来每 tick 都全量扫
    # /proc/net/nf_conntrack（同页 traffic_by_device / traffic_top_ports 早已
    # SWR 10s，唯独这里还在裸扫，是该页最后一个逐 tick 重扫描）。
    # conntrack 扫描从每 3s 降到 ≤ 每 10s（≈ -70%）；告警展示最多陈旧 ~13s，
    # 可接受：TG 推送走 cron（2 分钟一扫）不受影响，阈值变更后 10s 内自然生效。
    CACHE_F="$CACHE_DIR/traffic_alerts.json"
    P_into _force; FORCE=$_PV
    _alerts_compute() {
    ALERT_LOG=/tmp/wan2admin_alerts.log
    ALERTS=""
    THRESHOLD_MBPS=$(uci -q get wan2admin.alert.mbps_threshold 2>/dev/null || echo 50)
    THRESHOLD_CONN=$(uci -q get wan2admin.alert.conn_threshold 2>/dev/null || echo 200)
    # 🔒 强校验：uci 返回空 / 非数字会破后面 awk 表达式 + JSON 输出（同 cron 的修复）
    # R119: 0?* 补禁前导零 — 旧 _is_num 放行 0200/09，下方 printf %d 按八进制
    # 吐 128 / 报 invalid number 吐 0（沙箱复现；写侧 params_set 同轮已堵）
    case "$THRESHOLD_MBPS" in ''|*[!0-9]*|0?*) THRESHOLD_MBPS=50 ;; esac
    case "$THRESHOLD_CONN" in ''|*[!0-9]*|0?*) THRESHOLD_CONN=200 ;; esac
    [ ${#THRESHOLD_MBPS} -le 6 ] || THRESHOLD_MBPS=50
    [ ${#THRESHOLD_CONN} -le 6 ] || THRESHOLD_CONN=200

    # 检查每个设备连接数 + 持久化告警
    # 单 awk 做完：conntrack 聚合 + leases 主机名 join + 1h 去重 + 追加告警日志。
    # 安全语义不变：ip 严格校验（进 JSON/日志前），HOST 白名单清洗 + 截 32 字符，
    # msg 其余成分全是数字 — 无需 jesc。
    ALERTS=$(awk -F'src=' -v t="$THRESHOLD_CONN" -v now="$_NOW" \
                 -v leases=/tmp/dhcp.leases -v alog="$ALERT_LOG" '
        BEGIN {
            while ((getline l < leases) > 0) {
                split(l, f, " ")
                h = f[4]; if (h == "*") h = ""
                gsub(/[^a-zA-Z0-9._-]/, "", h)
                host[f[3]] = substr(h, 1, 32)
            }
            close(leases)
            # 预载去重表：ts|conn:ip|level|msg → last[ip]=ts（取最后一条，同原 tail -1）
            # R146: 首字段限 1~10 位纯数字 — 撕裂粘连行（半截 ts + 下一条 O_APPEND
            # 粘上，R136 CSV 同机制）产出 11~19 位纯数字，+0 后 now-last 恒为巨大
            # 负数 → 该 ip 的告警行从此永不再追加（历史/去重记录静默断流，沙箱
            # awk 单元复现）。cron 侧 log_alert 同轮同修
            while ((getline l < alog) > 0) {
                split(l, f, "|")
                if (f[2] ~ /^conn:/ && f[1] ~ /^[0-9]{1,10}$/) last[substr(f[2], 6)] = f[1] + 0
            }
            close(alog)
        }
        /ESTABLISHED|SYN_SENT/ {
            for (i = 1; i <= NF; i++)
                if ($i ~ /^(192\.168\.|10\.|172\.(1[6-9]|2[0-9]|3[01])\.)/) { split($i, a, " "); n[a[1]]++ }
        }
        END {
            out = ""
            for (ip in n) {
                if (n[ip] <= t + 0) continue
                if (ip !~ /^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$/) continue
                h = host[ip]
                # R194: busybox awk ≤1.33 把 `ip ((…))` / `out ((…))` 当函数调用
                # （ddns_get 同修）— 恰在「有设备超阈值」该出告警的时刻整程死亡：
                # ALERTS 空、告警日志 print >> 也不跑（面板告警 + 历史双静默）
                msg = "设备 " ip
                if (h != "") msg = msg " (" h ")"
                msg = msg " 连接数 " n[ip] " 异常高（阈值 " t "）"
                if (out != "") out = out ","
                out = out "{\"level\":\"warn\",\"type\":\"conn\",\"msg\":\"" msg "\"}"
                if (!(ip in last) || now - last[ip] > 3600)
                    print now "|conn:" ip "|warn|" msg >> alog
            }
            printf "%s", out
        }
    ' "$(_ct_snap_path)" 2>/dev/null)

    # alert log 截断在 cron GC（wan2admin-cron.sh §5.10，Round 103 挪过去的）

    printf '{"alerts":[%s],"threshold":{"mbps":%d,"conn":%d}}' "$ALERTS" "$THRESHOLD_MBPS" "$THRESHOLD_CONN"
    }
    if [ -f "$CACHE_F" ] && [ "$FORCE" != "1" ]; then
        AGE=$((_NOW - $(date -r "$CACHE_F" +%s 2>/dev/null || echo 0)))
        cat "$CACHE_F"
        if [ "$AGE" -gt 10 ]; then
            swr_refresh "$CACHE_F" _alerts_compute "traffic_alerts"
        fi
        exit 0
    fi
    _alerts_compute | swr_sync_pipe "$CACHE_F"
    ;;

*) _FAST_HIT=0 ;;
esac; _FAST_RC=$?; [ "$_FAST_HIT" = 1 ] && exit "$_FAST_RC"
_FAST_HIT=1
case "$ACTION" in

proc_list)
    out_json
    P_into sort;  SORT=$_PV    # 0-fork（实时模式每 3s 打一次）
    P_into limit; LIMIT=$_PV
    _is_num "$LIMIT" || LIMIT=30   # 非数字原来会让 head -n 报错 → procs 静默变空
    # R198: 前导零剥除 — _is_num 放行 010/007，下方两个 test 钳位按十进制比较后
    # 原串直达行尾 "limit":%s 裸插 JSON 数字槽：{"limit":010} 违反 RFC 8259 数字
    # 文法，调用方 JSON.parse 必炸、整个响应作废（真 dispatch 复现）。_psn_ztrim
    # 纯内建 0 fork（面板恒发 15/30/50/100 不受影响 — API 侧独立成立，R110 同则）
    _psn_ztrim "$LIMIT"; LIMIT=$_PZ
    [ "$LIMIT" -gt 100 ] 2>/dev/null && LIMIT=100
    [ "$LIMIT" -lt 5 ] 2>/dev/null && LIMIT=5
    # SORT 默认必须给 SORT_FIELD（之前 case 漏 *) 默认会让 sort -rn 拿空 key → 空结果）
    case "$SORT" in cpu|mem|pid) ;; *) SORT=mem ;; esac

    # 性能：合并 4 个独立 awk 成 1 个 — 一次扫 meminfo + stat + loadavg + 拿 total_jiffies
    SUMMARY=$(awk '
        # /proc/meminfo
        FILENAME ~ /meminfo$/ {
            if ($1 == "MemTotal:")    mt = $2
            else if ($1 == "MemFree:")     mf = $2
            else if ($1 == "MemAvailable:") ma = $2
            next
        }
        # /proc/loadavg (单行)
        FILENAME ~ /loadavg$/ {
            la = $1 "/" $2 "/" $3
            next
        }
        # /proc/stat 第 1 行 cpu ...
        FILENAME ~ /\/stat$/ && $1 == "cpu" {
            tot = $2+$3+$4+$5+$6+$7+$8
            idle = (tot > 0) ? $5*100/tot : 0
            cpu_tot = tot   # 总 jiffies — top 算 CPU% 用
            cpu_idle = $5   # idle jiffies — R217 概览卡区间 CPU% 用
            nextfile
        }
        END {
            if (ma == "") ma = mf
            used = mt - ma
            # R128: cpu_tot 走 %.0f — busybox awk printf %d 对 ≥2^31 吐 -2147483648
            # （R125 traffic_by_device 同族）。总 jiffies = 核数×100Hz×开机秒，
            # 双核 124 天 / 四核 62 天必跨线：跨线后 TOT 头带负号被 _is_num 拒
            # → SNAP_PREV_TOTAL 永远归 0 → DELTA_TOTAL 恒 0 → 全表 CPU% 直到
            # 重启都是 0、前端永远「首次 0%」、sort=cpu 排序失效。%.0f 在
            # double 2^53 内精确；下游 test -gt / $(( )) 是 64 位、awk -v 收
            # double，均沙箱核对无损（mt/ma 等 KB 量级不可达 2^31，维持 %d）。
            # R217: cpu_idle 同理 %.0f — idle 是空闲路由器 tot 的主体，同窗口跨线
            printf "%d %d %d %d %.1f %s %.0f %.0f", mt+0, mf+0, ma+0, used, idle+0, la, cpu_tot+0, cpu_idle+0
        }
    ' /proc/meminfo /proc/loadavg /proc/stat)
    # 性能：set 内建分词替代 5 个 echo|cut fork
    set -- $SUMMARY
    MEM_TOTAL=$1; MEM_FREE=$2; MEM_USED=$4; CPU_IDLE_PCT=$5; LOAD=$6; CPU_TOTAL_JIFFIES=$7; CPU_IDLE_JIFFIES=$8
    # 性能：glob + $# 内建计数替代 ls|wc|tr 管道（省 3 fork；/proc 恒有进程，glob 必中）
    set -- /proc/[0-9]*
    PROC_COUNT=$#
    NUM_CORES=$(awk '$1 ~ /^processor$/{n++} END{print n+0}' /proc/cpuinfo)
    [ "${NUM_CORES:-0}" -lt 1 ] 2>/dev/null && NUM_CORES=1

    # === top-style CPU% via 快照 diff ===
    # 思路：保存当前所有 pid 的 jiffies + total_cpu_jiffies + 时间戳到 /tmp，
    #       下次调用读取，算每个 pid 的 delta_jiffies / delta_total * 100 = real CPU%。
    #       首次调用没快照 → cpu_pct=0（前端会显示 "—"）
    # 5min 以上的快照不用（用户离开过久，delta 不再有意义）
    SNAP_F=/tmp/wan2admin_proc_snap
    SNAP_AGE=999
    SNAP_PREV_TOTAL=0
    SNAP_PREV_IDLE=""
    if [ -f "$SNAP_F" ]; then
        # 第 1 行: TS:<unix秒> TOT:<cpu_total_jiffies> IDLE:<cpu_idle_jiffies>
        # （IDLE 段 R217 新增；升级瞬间的旧格式头无此段 — 下方按缺席回落处理）
        HEAD=$(head -1 "$SNAP_F" 2>/dev/null)
        case "$HEAD" in
            "TS:"*)
                SNAP_TS=${HEAD#TS:}
                SNAP_TS=${SNAP_TS%% *}
                SNAP_PREV_TOTAL=${HEAD#*TOT:}
                SNAP_PREV_TOTAL=${SNAP_PREV_TOTAL%% *}   # 剥 " IDLE:..." 尾段（旧头无空格 no-op）
                case "$HEAD" in
                    *" IDLE:"*) SNAP_PREV_IDLE=${HEAD#*IDLE:}; SNAP_PREV_IDLE=${SNAP_PREV_IDLE%% *} ;;
                esac
                # 校验都是数字（_is_num 内建，替代 2 个 echo|grep 管道 = 4 fork）
                _is_num "$SNAP_TS" || SNAP_TS=$_NOW
                _is_num "$SNAP_PREV_TOTAL" || SNAP_PREV_TOTAL=0
                _is_num "$SNAP_PREV_IDLE" || SNAP_PREV_IDLE=""
                SNAP_AGE=$((_NOW - SNAP_TS))
                [ "$SNAP_AGE" -lt 0 ] && SNAP_AGE=999
                [ "$SNAP_AGE" -gt 300 ] && SNAP_PREV_TOTAL=0   # 太久不算
                ;;
        esac
    fi

    # 自家服务集合
    SELF_PATTERNS="wan2admin|uhttpd.*7777|api\\.sh"

    # Pass 1：awk 一次性扫所有 /proc/[pid]/stat
    # sort=cpu/pid → 跳过 status（少 ~230 个文件读，省 ~200ms）
    # sort=mem    → 必须读 status 拿 VmRSS
    NEED_RSS=0
    [ "$SORT" = "mem" ] && NEED_RSS=1
    # delta_total: cpu 总 jiffies 增量。0 表示无有效基线，cpu_pct 都返 0
    DELTA_TOTAL=0
    [ "$SNAP_PREV_TOTAL" -gt 0 ] 2>/dev/null && [ "$CPU_TOTAL_JIFFIES" -gt "$SNAP_PREV_TOTAL" ] 2>/dev/null && \
        DELTA_TOTAL=$((CPU_TOTAL_JIFFIES - SNAP_PREV_TOTAL))
    # R217: 概览卡「CPU 使用」— cpu_idle_pct 原是 /proc/stat 开机累计口径（开机
    # 平均，长开机后一次刷新 ±0.001% 量级、对当前负载纹丝不动，与同屏进程行的
    # snapshot-diff CPU% 自相矛盾）。有基线时改用与进程行同口径的区间 idle：
    # Δidle/Δtotal（同一次 awk 读 /proc/stat 的单调计数对，ΔI≤ΔT 数学保证）；
    # -ge 守卫防手改快照的畸形 IDLE 拼出 "-0.-5" 类非法 JSON 数字（_is_num 只保
    # 纯数字不保量级）。无基线（首帧 / 升级瞬间旧格式头 / 快照>300s）回落开机
    # 平均，cpu_win_sec=-1 供前端如实标注「开机平均」——与进程列「首次 0%」同则
    CPU_WIN_SEC=-1
    if [ "$DELTA_TOTAL" -gt 0 ] && [ -n "$SNAP_PREV_IDLE" ] && [ "$CPU_IDLE_JIFFIES" -ge "$SNAP_PREV_IDLE" ] 2>/dev/null; then
        _IDLE_PM=$(( (CPU_IDLE_JIFFIES - SNAP_PREV_IDLE) * 1000 / DELTA_TOTAL ))
        CPU_IDLE_PCT="$((_IDLE_PM / 10)).$((_IDLE_PM % 10))"
        CPU_WIN_SEC=$SNAP_AGE
    fi
    # 排序字段先定（awk 内直接选 top-N 用）
    # sort=cpu 用 cpu_pct (字段 7) — 实时 CPU% 排序，跟真 top 一致
    case "$SORT" in
        mem) SORT_FIELD=2 ;;
        cpu) SORT_FIELD=7 ;;
        pid) SORT_FIELD=1 ;;
        *)   SORT_FIELD=2 ;;     # 防御：未知 sort → 默认走 mem 字段，不返空结果
    esac
    SNAP_TMP="${SNAP_F}.tmp.$$"
    # 性能：printf 内建喂 glob 给 awk（替代 ls -d 外部命令，省 1 exec）。
    # Round 100：top-N 选择与快照写入并进本 awk — 原来 $PROC_BASE 中间变量再喂
    # 两条链（snapshot echo|awk + TOP echo|awk|sort|head|cut ≈ 7 fork/3s 轮询）；
    # 现在全表只过这一个 awk，选择用反复取最大（P×N ≈ 300×30，awk 内微秒级），
    # tie-break 按整行字符串降序 = 原 sort -rn 的整行回退比较，输出顺序不变
    TOP=$(printf '%s\n' /proc/[0-9]* | awk \
        -v need_rss="$NEED_RSS" \
        -v snap_f="$SNAP_F" \
        -v snap_tmp="$SNAP_TMP" \
        -v snap_hdr="TS:$_NOW TOT:$CPU_TOTAL_JIFFIES IDLE:$CPU_IDLE_JIFFIES" \
        -v delta_total="$DELTA_TOTAL" \
        -v cores="$NUM_CORES" \
        -v sf="$SORT_FIELD" -v lim="$LIMIT" '
        BEGIN {
            # 新快照头（供下次调用算 delta）；后续每进程追加 "pid:jiffies"
            print snap_hdr > snap_tmp
            # 读快照里的 pid:jiffies 映射（跳过第一行 TS:/TOT: 头）
            if (delta_total > 0) {
                while ((getline ln < snap_f) > 0) {
                    if (substr(ln, 1, 3) == "TS:") continue
                    p = ln
                    sub(/:.*/, "", p)
                    j = ln; sub(/^[^:]+:/, "", j)
                    if (p ~ /^[0-9]+$/ && j ~ /^[0-9]+$/) prev[p+0] = j+0
                }
                close(snap_f)
            }
        }
        {
            pid = $0; sub(/\/proc\//, "", pid)
            stat_f = "/proc/" pid "/stat"

            if ((getline stat_line < stat_f) <= 0) { close(stat_f); next }
            close(stat_f)

            # 找最后一个 ) 安全切 comm（comm 内可能含空格 / 括号）
            n = length(stat_line); i = n
            while (i > 0 && substr(stat_line, i, 1) != ")") i--
            if (i == 0) next
            comm_only = stat_line
            sub(/^[0-9]+ \(/, "", comm_only)
            comm_only = substr(comm_only, 1, i - index(stat_line, "(") - 1)
            rest = substr(stat_line, i+2)
            split(rest, f, " ")
            state = f[1]; ppid = f[2]
            utime = f[12]+0; stime = f[13]+0
            # /proc/<pid>/stat 字段 24 是 rss (单位 pages)
            rss_pages = f[22]+0
            jiffies = utime + stime

            # === top 风格 CPU%（snapshot diff）===
            cpu_pct = 0
            if (delta_total > 0 && (pid+0) in prev) {
                dj = jiffies - prev[pid+0]
                if (dj > 0) {
                    # 单 pid 占 cpu 比例 = dj / delta_total
                    # × 100% × cores（top 用 each-core 100% 视角，所以最多 cores*100）
                    cpu_pct = dj * 100 * cores / delta_total
                    if (cpu_pct < 0) cpu_pct = 0
                    if (cpu_pct > 100 * cores) cpu_pct = 100 * cores   # 防 clock drift 异常
                }
            }

            # sort=mem 时需要精确 VmRSS (KB)，否则用 stat 的 rss_pages * 4
            if (need_rss) {
                statu_f = "/proc/" pid "/status"
                rss_kb = 0
                while ((getline ll < statu_f) > 0) {
                    if (ll ~ /^VmRSS:/) { split(ll, a, /[ \t]+/); rss_kb = a[2]+0; break }
                }
                close(statu_f)
            } else {
                rss_kb = rss_pages * 4   # 估算（4KB/page，aarch64 默认）
            }

            gsub(/\|/, "_", comm_only)
            print pid ":" jiffies > snap_tmp
            # cpu_pct 用 .1 精度（top 也是）；排序 key 用同样的 .1 舍入值，
            # 与原 sort -rn 解析行首打印值的行为一致
            nl++
            lines[nl] = sprintf("%s|%s|%s|%s|%s|%s|%.1f|%s", pid, rss_kb, jiffies, state, ppid, comm_only, cpu_pct, jiffies)
            if (sf == 1)      keys[nl] = pid + 0
            else if (sf == 2) keys[nl] = rss_kb + 0
            else              keys[nl] = sprintf("%.1f", cpu_pct) + 0
        }
        END {
            # R232: 哨兵尾行 — 顺序写语义（尾行完整落盘 ⟹ 前文全部落盘），
            # 供下方 tmp_ok 验完整后原地截掉；读端双正则天然跳过该行（防御）
            print "#WAN2ADMIN_TMP_EOF" > snap_tmp
            close(snap_tmp)
            for (r = 0; r < lim && r < nl; r++) {
                best = ""; bi = 0
                for (i = 1; i <= nl; i++)
                    if (!(i in done) && (bi == 0 || keys[i] > best || (keys[i] == best && lines[i] > lines[bi]))) { best = keys[i]; bi = i }
                if (bi == 0) break
                done[bi] = 1
                print lines[bi]
            }
        }
    ')
    # 快照原子落盘（awk 里已写好头 + 全表 pid:jiffies）
    # R232: -s 门 → tmp_ok 哨兵门 — busybox awk 对 ENOSPC exit 0 写出半截
    # snap_tmp（R163/R231 同族），-s 只验非空即 mv 装上撕裂快照：①尾段进程
    # 整行蒸发 → 下轮无 prev、烧 100% 的进程 CPU% 显示 0.0 且 sort=cpu 沉底；
    # ②撕裂恰断在 jiffies 数字中间（"9980:7161"→"9980:7"）仍过读端双正则
    # → prev 虚小、dj 虚大 → CPU% 捏造尖峰直至 cores×100 封顶（loopfs 复现
    # 400.0）；③旧健康快照被 mv（rename 不需新空间恒成功）顶掉。现验哨兵尾
    # 行完整才 mv（tmp_ok 原地截哨兵，健康产物逐字节不变）；失败弃 tmp 保旧
    # 快照 — 陈旧但诚实：下轮 delta 窗口拉长，CPU% 仍真实。孤儿 tmp 已有
    # cron GC §5.3 wan2admin_proc_snap.tmp.* 兜底
    if tmp_ok "$SNAP_TMP"; then
        mv "$SNAP_TMP" "$SNAP_F" 2>/dev/null || rm -f "$SNAP_TMP" 2>/dev/null
    else
        rm -f "$SNAP_TMP" 2>/dev/null
        echo "[$(date '+%F %T')] proc_list snapshot write failed (disk full?)" >> /tmp/wan2admin_errors.log 2>/dev/null
    fi

    # Pass 2（仅 top N）：补 cmdline。
    # 性能重写：原来 shell 循环里每进程 `$(tr < /proc/pid/cmdline)` = 1 subshell + 1 tr
    # ≈ 2 fork × LIMIT（默认 30 = 60 个进程/次刷新，limit=100 时 200 个）。
    # 现在一次 `ps w` 全表进 awk 按 pid join — 固定 2 fork，与 LIMIT 无关。
    # 顺带解决 cmdline 内嵌 \0/\n/| 的 JSON 破坏问题：cmd 直接来自 ps 的 join，
    # 不再混进管道分隔记录（ps 把 \0 转空格；罕见的 argv 内嵌 \n 尾巴行
    # 不会匹配 want[] 里的 pid，最多命令显示截短，JSON 永远合法）。
    # COMMAND 列号从表头动态找 — BusyBox ps 编译选项不同列布局不同
    # (PID USER COMMAND / PID USER VSZ STAT COMMAND)，写死会错位。
    PROCS_JSON=$( { printf '%s\n===PS===\n' "$TOP"; ps w 2>/dev/null; } | awk -F'|' -v pat="$SELF_PATTERNS" '
        function jesc(s,   r) {
            r = s
            gsub(/\\/, "\\\\", r)
            gsub(/"/, "\\\"", r)
            gsub(/\r/, "\\r", r)
            gsub(/\t/, " ", r)
            # 控制字符 (0x00-0x1F 除 \r\t) → ? — 防 JSON.parse 异常
            gsub(/[\001-\010\013\014\016-\037]/, "?", r)
            return r
        }
        $0 == "===PS===" { psmode = 1; next }
        psmode {
            nw = split($0, w, /[ \t]+/)
            o = (w[1] == "") ? 1 : 0        # pid 右对齐时行首有空白
            if (!cmdcol) {                  # 表头行：定位 COMMAND 列
                for (i = 1 + o; i <= nw; i++)
                    if (w[i] == "COMMAND") { cmdcol = i - o; break }
                next
            }
            p = w[1 + o]
            if (!(p in want)) next
            c = ""
            # R194: busybox awk ≤1.33 把 `c ((…))` 当函数调用（ddns_get 同修）—
            # 首行 ps 记录即死，PROCS_JSON 恒空（进程页永远空表）
            for (i = cmdcol + o; i <= nw; i++) { if (i > cmdcol + o) c = c " "; c = c w[i] }
            cmd[p] = c
            next
        }
        NF >= 7 {
            order[++cnt] = $1
            want[$1] = 1
            rss[$1] = $2; jiff[$1] = $3; st[$1] = $4
            ppid[$1] = $5; comm[$1] = $6; cpu[$1] = $7
        }
        END {
            for (i = 1; i <= cnt; i++) {
                p = order[i]
                c = (p in cmd && cmd[p] != "") ? cmd[p] : "[" comm[p] "]"
                # R115: 截断必须在 jesc 之前 — 对转义后串 substr 会把 \" \\ \r 切成
                # 孤立 \ 接 "..."（\. 非法转义），任一进程 cmdline 的转义对恰跨 137/138
                # 边界就让整个 proc_list JSON.parse 失败、进程页整页打不开（tg_test
                # 同族 bug 早修过，这里漏网；沙箱构造 argv0 真实 dispatch 复现）
                if (length(c) > 140) c = substr(c, 1, 137) "..."
                c = jesc(c); cm = jesc(comm[p])
                self = (c ~ pat) ? "true" : "false"
                printf "%s{\"pid\":%s,\"rss_kb\":%s,\"jiffies\":%s,\"state\":\"%s\",\"ppid\":%s,\"comm\":\"%s\",\"cpu_pct\":%s,\"cmd\":\"%s\",\"self\":%s}", \
                    (i > 1 ? "," : ""), p, rss[p], jiff[p], st[p], ppid[p], cm, cpu[p]+0, c, self
            }
        }
    ')

    # snapshot_age: 前端用于显示 "CPU 过去 Xs"；无基线时 -1 表示首次
    # cpu_win_sec: 概览卡 CPU 使用的测量窗口；-1 表示无基线回落开机平均（R217）
    SNAP_AGE_OUT=-1
    [ "$DELTA_TOTAL" -gt 0 ] 2>/dev/null && SNAP_AGE_OUT=$SNAP_AGE
    printf '{"summary":{"proc_count":%s,"mem_total_kb":%s,"mem_used_kb":%s,"mem_free_kb":%s,"cpu_idle_pct":%s,"loadavg":"%s","cores":%s,"snapshot_age_sec":%s,"cpu_win_sec":%s},"sort":"%s","limit":%s,"procs":[%s]}' \
        "$PROC_COUNT" "${MEM_TOTAL:-0}" "${MEM_USED:-0}" "${MEM_FREE:-0}" "${CPU_IDLE_PCT:-0}" "$LOAD" \
        "$NUM_CORES" "$SNAP_AGE_OUT" "$CPU_WIN_SEC" \
        "$SORT" "$LIMIT" "$PROCS_JSON"
    ;;

*)
    _FAST_HIT=0
    ;;

esac
_FAST_RC=$?
[ "$_FAST_HIT" = 1 ] && exit "$_FAST_RC"

# ---------- 主 case 专用的工具函数（R311 从前置区挪来）----------
# 下面这些函数只被主 case（及彼此）调用；热路径快速分发在上面已经 exit，
# 放在这里，轮询请求就不必每次解析它们。快速分发里要用的函数必须定义在快速分发之前。

# ---------- dual-ddns.sh 后端辅助函数（R312：面板 DDNS 后端由 ddns-go 换成 dual-ddns.sh）----------
# 只被主 case 的 ddns_* 处理分支调用，放在快速分发 exit 之后（prelude-trim）。
# dual-ddns：面板改脚本里的 MAIN_DOMAINS，再跑一遍脚本。ddns-go 已停用。
DUAL_DDNS=/data/usr/optimize/dual-ddns.sh

dual_ddns_cron_on() {
    grep -q '/data/usr/optimize/dual-ddns.sh' /etc/crontabs/root 2>/dev/null
}

dual_ddns_zone() {
    sed -n 's/^ZONE_NAME="\([^"]*\)"$/\1/p' "$DUAL_DDNS" 2>/dev/null | head -n 1
}

dual_ddns_mains() {
    sed -n 's/^MAIN_DOMAINS="\([^"]*\)"$/\1/p' "$DUAL_DDNS" 2>/dev/null | head -n 1
}

# www:example.com → www.example.com。成功时打印规范名，失败返回 1。
dual_norm_domain() {
    D="$1"
    case "$D" in
        *:*)
            LEFT=${D%%:*}
            RIGHT=${D#*:}
            case "$LEFT" in ''|*.*|*[!A-Za-z0-9-]*) return 1 ;; esac
            case "$RIGHT" in ''|*:*|*.*) ;; *) return 1 ;; esac
            D="${LEFT}.${RIGHT}"
            ;;
    esac
    # 总长 <=253：正则 {0,61} 已约束每标签 <=63，但没有整串上限；补齐
    # ddns-go 侧 {3,253} 的总长门（超长域名 provider 侧必拒），在写
    # MAIN_DOMAINS 前拦下，保持 err-before-write / 零写。
    [ "${#D}" -le 253 ] || return 1
    echo "$D" | grep -qE '^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$' || return 1
    printf '%s' "$D"
}

dual_ddns_write_mains() {
    LIST="$1"
    [ -w "$DUAL_DDNS" ] || err "dual-ddns.sh 不可写"
    TMP="/data/usr/optimize/.dual-ddns.new.$$"
    awk -v list="$LIST" '
        /^MAIN_DOMAINS="/ {
            if (seen++) { print; next }
            print "MAIN_DOMAINS=\"" list "\""
            next
        }
        { print }
        END { if (!seen) exit 1 }
    ' "$DUAL_DDNS" > "$TMP" || {
        rm -f "$TMP"
        err "脚本里没有 MAIN_DOMAINS 行，未改"
    }
    if cmp -s "$TMP" "$DUAL_DDNS" 2>/dev/null; then
        rm -f "$TMP"
        return 0
    fi
    cp "$DUAL_DDNS" "${DUAL_DDNS}.bak" 2>/dev/null
    mv "$TMP" "$DUAL_DDNS" || {
        rm -f "$TMP"
        err "脚本落盘失败，未改"
    }
    chmod +x "$DUAL_DDNS" 2>/dev/null
}

dual_ddns_run() {
    [ -x "$DUAL_DDNS" ] || return 1
    mkdir -p /tmp/dual-ddns
    : > /tmp/dual-ddns/force
    "$DUAL_DDNS" >/dev/null 2>&1 || true
}

# 性能：jesc 带行数上限版 — 等价 `head -n N | jesc`（NR 超限即 exit，与 head 同为
# 流式提前退出），每处省 1 个 head fork；诊断/运维只读路径共 ~10 处调用
jesc_n() {
    awk -v n="$1" 'BEGIN{ORS=""} NR>n{exit} {
        gsub(/\\/, "\\\\");
        gsub(/"/, "\\\"");
        gsub(/\r/, "\\r");
        gsub(/\t/, "\\t");
        gsub(/[\001-\010\013\014\016-\037]/, "?");
        if (NR>1) print "\\n";
        print
    }'
}

# 性能：shell 内建 JSON 转义（单行短字符串用，快路径 0 额外 fork）
# Round 103 补：原快路径只查 \ 和 " — 值含字面 Tab/CR/LF 而无引号时原样通过，
# 裸控制字符照样打破 JSON（与 crash_versions Tab bug 同根因）。
# [![:print:]] 一个 glob 类捕获全部控制字符（busybox ash 实测 Tab/CR/LF 均命中）；
# UTF-8 中文会误命中退回 jesc — 无害（jesc 对安全字符原样输出，只多 1 fork，
# 且调用方全是低频读端点），比漏放控制字符安全。
_jesc_inline() {
    _s=$1
    case "$_s" in
        *\\*|*\"*|*[![:print:]]*) printf '%s' "$_s" | jesc ;;
        *) printf '%s' "$_s" ;;
    esac
}

# 性能：shell 内建 MAC 校验（替代 echo X | grep -qE 正则）
_is_mac() { case "$1" in [0-9A-F][0-9A-F]:[0-9A-F][0-9A-F]:[0-9A-F][0-9A-F]:[0-9A-F][0-9A-F]:[0-9A-F][0-9A-F]:[0-9A-F][0-9A-F]) return 0 ;; *) return 1 ;; esac; }

# 安全+性能：通用「字符集 + 长度」校验，等价 echo X | grep -qE '^[SET]{MIN,MAX}$'（0 fork）。
# $1=值 $2=字符集（case 括号内类，如 'a-zA-Z0-9_-'，'-' 须置末尾）$3=min $4=max。
# 关键：case 对「整串」匹配 —— 与 echo|grep 逐行匹配不同，值内嵌 \n（%0A 注入）
# 时 grep 只要某一行合法即放行、整值（含换行）继续流向 sed/awk/curl 造成注入；
# case 的 *[!SET]* 会因换行不在字符集而整串拒绝，天然堵住换行注入。
_charset_len() {
    case "$1" in *[!$2]*) return 1 ;; esac
    _csl=${#1}
    [ "$_csl" -ge "$3" ] && [ "$_csl" -le "$4" ]
}

# 安全：WireGuard/base64(32B) 密钥校验 — 精确匹配 wireguard-tools key_from_base64
# 的接受面。32 字节值 base64 恒为 44 字符（10 组×3B + 末组 2B → 3 编码字符 + 1 个
# '='），且末组只承载 16 bit：第 43 字符低 2 bit 必为 0 → 只能取规范子集
# {A E I M Q U Y c g k o s w 0 4 8}（真 wg pubkey 逐字符暴力枚举实证 16 个）。
# R182: 旧实现（等价 grep -qE '^[A-Za-z0-9+/]{42,44}=?$'）放行 42/43/44 无填充、
# 42+'='、44+'='、非规范第 43 字符等一切 wg setconf/syncconf 会拒的形态。
# wg_add_peer/batch/toggle_psk 的密钥由 genkey/pubkey/genpsk 生成恒规范无害，
# 但 wg_import_peer 的 pubkey/psk 是**用户粘贴**：少一个尾 '='（复制常见丢失）、
# 长度差一位一类坏 key 照样通过校验写进 wg0.conf 且回 ok:true，此后 wg syncconf
# 永久解析失败（新老 peer 运行时增删全部静默失效）、重启 setconf 整体拒载 →
# 隧道 0 peer 起不来（真 wg 内核态 setconf/syncconf 双双 rc=1 实证；R114/R133/
# R148「空值/坏 key 中毒 conf」同族的用户输入维度漏网）。生成侧密钥恒满足新
# 约束，收紧对其无副作用；del/toggle 的 pubkey 仅作匹配用，收紧只是把坏 key
# 从「未找到该 peer」提前成「格式错」，语义不变。
_is_b64key() {
    case "$1" in
        *=) ;;                                    # 必须有恰一个尾 '='
        *) return 1 ;;
    esac
    _bk=${1%=}
    [ "${#_bk}" -eq 43 ] || return 1              # 去尾 '=' 后恰 43 字符（总长 44）
    case "$_bk" in *[!A-Za-z0-9+/]*) return 1 ;; esac
    # 第 43 字符（去 '=' 后末字符）低 2 bit 必为 0，否则 wg 判「不是正确格式」
    case "${_bk#"${_bk%?}"}" in
        [AEIMQUYcgkosw048]) ;;
        *) return 1 ;;
    esac
    return 0
}

# 安全：严格 IPv4 校验（纯内建 0 fork）— 4 段十进制、每段 0-255、禁前导零。
# 旧 grep 正则（[0-9]{1,3} 一类）放行 999 段和 09 前导零：wireguard-tools 的
# inet_pton 两者都拒 → 一旦写进 wg0.conf，之后所有 wg syncconf 静默整体失败
# （conf 中毒：改不了配置、重启后隧道起不来）。前导零同时会让 ash $((...))
# 当八进制解析（09 直接 arithmetic error 中断脚本）。
_is_ip4() {
    _ipv=$1 _ipn=0
    case "$_ipv" in ''|*[!0-9.]*) return 1 ;; esac
    while :; do
        _ipo=${_ipv%%.*}
        case "$_ipo" in
            0|[1-9]|[1-9][0-9]|1[0-9][0-9]|2[0-4][0-9]|25[0-5]) ;;
            *) return 1 ;;
        esac
        _ipn=$((_ipn + 1))
        [ "$_ipv" = "$_ipo" ] && break
        _ipv=${_ipv#*.}
    done
    [ "$_ipn" -eq 4 ]
}

# 安全：Telegram bot token 校验，等价 grep -qE '^[0-9]+:[A-Za-z0-9_-]+$'。
# token/chat_id 后续拼进 api.telegram.org 的 curl URL，换行会造成 CRLF 注入 → 必须整串校验。
_is_tgtoken() {
    case "$1" in *:*) ;; *) return 1 ;; esac
    _ttl=${1%%:*}; _ttr=${1#*:}
    _is_num "$_ttl" || return 1
    [ -n "$_ttr" ] || return 1
    case "$_ttr" in *[!A-Za-z0-9_-]*) return 1 ;; esac
    return 0
}

# R198: cron 字段前导零归一化（仅在 _cron_field 校验通过后调用 — 文法已收敛为
# * | N | A-B，带可选 /S）。busybox crond ParseField 按 strtol(base=10) 读数字，
# "05"/"028" 与 "5"/"28" 是**同一调度**（真机代 1.36 crond 活体实证：两形态行
# 同分钟双双执行）— 但 crash_cron_add/del 的防重/删除是字符串等值比较，前导零
# 形态一路放行成重复行（task 104 = 同一分钟并发两个 task.sh：双重内核重启 +
# 下载互踩，R113 多空格绕过同族）。归一化让存储/防重/删除三方对同一调度只有
# 一个书写形态。逐 token 复用 _psn_ztrim（"0" 保留单零）；结果放 _CZN，0 fork
_cron_zn() {
    _CZN=""; _cznr="$1,"
    while [ -n "$_cznr" ]; do
        _czne=${_cznr%%,*}; _cznr=${_cznr#*,}
        _czns=""
        case "$_czne" in */*) _czns=${_czne#*/}; _czne=${_czne%%/*} ;; esac
        case "$_czne" in
            '*') ;;
            *-*)
                _czna=${_czne%%-*}; _cznb=${_czne#*-}
                _psn_ztrim "$_czna"; _czna=$_PZ
                _psn_ztrim "$_cznb"; _cznb=$_PZ
                _czne="$_czna-$_cznb"
                ;;
            *) _psn_ztrim "$_czne"; _czne=$_PZ ;;
        esac
        if [ -n "$_czns" ]; then _psn_ztrim "$_czns"; _czne="$_czne/$_PZ"; fi
        _CZN="${_CZN:+$_CZN,}$_czne"
    done
}

# 安全：ShellCrash 配置文件名校验，等价 grep -qE '^[A-Za-z0-9_-]{1,64}\.(json|yaml|yml)$'。
_is_cfgfile() {
    case "$1" in
        *.json) _cff=${1%.json} ;;
        *.yaml) _cff=${1%.yaml} ;;
        *.yml)  _cff=${1%.yml} ;;
        *) return 1 ;;
    esac
    [ -n "$_cff" ] || return 1
    _cfl=${#_cff}
    [ "$_cfl" -ge 1 ] && [ "$_cfl" -le 64 ] || return 1
    case "$_cff" in *[!A-Za-z0-9_-]*) return 1 ;; esac
    return 0
}

# R126: 追加前补尾换行 — 手编目标文件缺尾换行时 `echo >>` 会把新行拼进旧末行：
# providers.cfg（旧订阅 URL 被拼污染 + 新订阅静默丢失）、wan2_baidu.conf（拼出
# dnsmasq 非法行，随后的 dnsmasq restart 可致整网 DNS 挂）、ShellCrash.cfg、
# crontab（新任务/看门狗行拼进上一行注释里静默失效，且 grep -q 自检从此恒真
# 永不自愈）— 五处沙箱均复现，全部照回 ok:true。末字节非 \n 时先补一个换行；
# tail -c1 命令替换剥尾 \n：正常文件（尾 \n）得空串 = no-op，1 fork 仅低频写路径。
# wg0.conf / firewall.user 的 cat >> 首行为空行（天然自封口）不需要；
# known_devices 追加前有 awk 全量重写归一化，同样免疫。
_nl_guard() {
    [ -s "$1" ] && [ -n "$(tail -c 1 "$1" 2>/dev/null)" ] && echo >> "$1"
    return 0
}

# R180: 带守卫的 uci commit（R179 家族收口，替换各端点裸 `uci commit <cfg>`）—
# ① _ucsnap 快照真身；② 记提交前 `uci show` 键行数（merged 视图 = 提交后应有
# 状态，行数含 staged 增删）；③ commit；④ show 解析门 + 键行数门。判据覆盖三种
# 失败形态：destroy（0 字节真身）→ show 空输出计 0 行；半截截在行中 → parse 炸
# rc≠0；半截恰截在行界（stdio 4KB 整块尾恰逢换行，parse 不炸、目标键还可能恰在
# 幸存前缀里，get 回读也过）→ 尾部 section/option 键行丢失，行数必短 — R179
# get+parse 双门的最后盲区在此闭合，del 类调用（目标键本该消失，get 无从回读）
# 更是只有行数门可判。返回非 0 = 未完整落盘，调用方补目标值 get 回读后走
# _ucundo + 诚实 err；成功路径调用方 rm "$_UCSNAP_T"。
_uccommit() {
    _ucsnap "$1"
    _UCC_PRE=$(uci -q show "$1" 2>/dev/null | grep -c "^$1\.")
    uci commit "$1" 2>/dev/null
    _UCC_POST=$(uci -q show "$1" 2>/dev/null) || return 1
    [ "$(printf '%s\n' "$_UCC_POST" | grep -c "^$1\.")" = "$_UCC_PRE" ]
}

# 安全：clash group/node 名清洗校验 — 防 curl URL / CRLF 注入。
# 节点名可含中文 / 空格 / -_ . @ [] 等，但绝不能含控制字符或 " ' \ < >
# 注意：不能用 grep -E '[\r\n]' —— BusyBox/POSIX grep 把方括号里的 \r\n 当字面 r/n，
#   既误拒含 r/n 的正常名字（几乎所有英文节点名），又漏过真正的 CRLF。
# 改用 tr 删危险字节后比长度：长度变了 = 含危险字符。多字节中文不受影响（只删目标 ASCII 字节）。
_node_clean() {
    _nc=$(printf '%s' "$1" | tr -d '\001-\037\177"'"'"'\\<>')
    [ "${#_nc}" = "${#1}" ]
}

# URL-encode（用于 path 拼 — clash group/node 名常含中文/空格）
# 用 awk + percent-encode 表，纯字符串操作，0 fork
_url_enc() {
    printf '%s' "$1" | awk '
        BEGIN { for (i=0;i<256;i++) h[sprintf("%c",i)] = sprintf("%%%02X",i) }
        {
            s = $0; r = ""; n = length(s)
            for (i = 1; i <= n; i++) {
                c = substr(s, i, 1)
                if (c ~ /[A-Za-z0-9_.~-]/) r = r c
                else r = r h[c]
            }
            print r
        }
    '
}

# ---------- ShellCrash 订阅刷新（任务 105 的 cron CLI 子系统，从主目录移植）----------
# 整段放在热路径快速分发 exit 之后：只被下方的 cron CLI 执行块调用，前端轮询
# 命中快速分发即 exit，不会解析本段（prelude-trim）。依赖 _crash_db_port /
# _crash_capi / _node_clean / _url_enc 均在本行之前定义。
# 移植说明：主目录原版用裸 curl 直连控制器；本移植改走 _crash_capi（R298），
# 带上 external-controller secret —— 设了 secret 后裸调恒 401，与面板 crash_proxy_*
# 四处同源的既有硬化，不可回退。控制器端对齐仍交给 /data/usr/bin/shellcrash-align.sh
# （其内部调用 /data/usr/bin/provider-sync 这个 Go 二进制；二进制与部署接线是另一项任务）。
# 面板侧的订阅更新入口（crash_sub_update / crash_run_task 105）保持 R311 的 task.sh 105
# 机制不动，本段只补 cron 以 `api.sh --shellcrash-provider-refresh` 直接触发的自给刷新。

# 刷新运行中 Mihomo 的 HTTP 提供商。日志只写来源名和结果，避免暴露订阅链接。
_crash_refresh_providers() {
    local port base providers names name encoded reply code ok fail reason body
    port=$(_crash_db_port)
    printf '[%s] 开始刷新运行中的代理订阅\n' "$(date '+%F %T')"
    [ "$port" != 0 ] || { echo "控制器端口配置无效"; return 1; }
    /data/usr/bin/shellcrash-align.sh "$port" || return 1
    base="http://127.0.0.1:$port/providers/proxies"
    body=$(mktemp /tmp/_crash_provider_list.XXXXXX) ||
        { echo "无法创建临时文件"; return 1; }
    # R298: 经 _crash_capi 带 external-controller secret；无 -f 故按 http_code 判读
    code=$(_crash_capi 8 -o "$body" -w '%{http_code}' "$base") || code=000
    case "$code" in
        200) ;;
        000) rm -f "$body"; echo "读取 Mihomo 提供商失败，请确认 ShellCrash 正在运行"; return 1 ;;
        401) rm -f "$body"; echo "Clash API 鉴权失败 — cfg 的 secret 与运行中核心不一致？重启内核后重试"; return 1 ;;
        *)   rm -f "$body"; echo "读取 Mihomo 提供商失败（HTTP $code）"; return 1 ;;
    esac
    providers=$(cat "$body"); rm -f "$body"
    if command -v jsonfilter >/dev/null 2>&1; then
        names=$(printf '%s\n' "$providers" | jsonfilter -e '@.providers[@.vehicleType="HTTP"].name' 2>/dev/null)
    elif command -v jq >/dev/null 2>&1; then
        names=$(printf '%s\n' "$providers" | jq -r '.providers[] | select(.vehicleType == "HTTP") | .name' 2>/dev/null)
    else
        echo "缺少读取提供商列表所需的 jsonfilter 或 jq"
        return 1
    fi
    [ -n "$names" ] || { echo "没有需要下载的在线订阅"; return 0; }
    reply=$(mktemp /tmp/_crash_provider_reply.XXXXXX) ||
        { echo "无法创建临时文件"; return 1; }
    ok=0
    fail=0
    while IFS= read -r name; do
        [ -n "$name" ] || continue
        if ! _node_clean "$name"; then
            echo "跳过含非法字符的提供商名称"
            fail=$((fail + 1))
            continue
        fi
        encoded=$(_url_enc "$name")
        : > "$reply"
        code=$(_crash_capi 25 -o "$reply" -w '%{http_code}' -X PUT "$base/$encoded") || code=000
        case "$code" in
            200|204) printf '%s：已刷新\n' "$name"; ok=$((ok + 1)); continue ;;
            000) reason="控制器请求失败或超时" ;;
            401) reason="Clash API 鉴权失败" ;;
            *) reason="Mihomo HTTP $code"
               if grep -qiE '403|Forbidden' "$reply"; then
                   reason="$reason，上游拒绝订阅请求"
               fi ;;
        esac
        printf '%s：失败（%s）\n' "$name" "$reason"
        fail=$((fail + 1))
    done <<EOF
$names
EOF
    rm -f "$reply"
    printf '刷新完成：%s 成功，%s 失败。\n' "$ok" "$fail"
    [ "$fail" -eq 0 ]
}

# 任务 105 单飞锁：与面板 crash_sub_update / crash_run_task 105 共用同一锁文件，
# 保证 cron 的 api.sh 刷新与面板的 task.sh 刷新永不并发互踩订阅配置。
_crash_lock_provider_refresh() {
    exec 9>>/tmp/_crash_task_105.lock 2>/dev/null
    flock -n 9 || return 1
    printf '%s\n' "$$" >&9
}

# 任务 105 的 cron CLI 执行块。走到这里说明 _CRASH_REFRESH_CLI 已在鉴权前置位
# （仅本机 cron 以 `api.sh --shellcrash-provider-refresh` 触发时为 1，HTTP 不可伪造）。
# 热路径已在快速分发 exit，不会解析/执行本块；普通 CGI 请求 _CRASH_REFRESH_CLI=0 跳过。
if [ "${_CRASH_REFRESH_CLI:-0}" = 1 ]; then
    _crash_lock_provider_refresh || exit 0
    _crash_refresh_providers > /tmp/_crash_update.log 2>&1
    exit $?
fi

# 写入 /data 持久启动器。小米 snapshot 重启后可能清掉 /etc/init.d，
# 所以自恢复入口必须放在 /data，并通过 firewall include / cron / auto_start 触发。
write_wan2admin_persist_script() {
    mkdir -p /data
    TMP_PERSIST=/tmp/wan2admin_init.sh.$$
    # R191: cat 退出码守卫（R190 crontab 满盘蒸发同族 — 「/tmp 中转真值恒
    # 完整」前提不可信）：/tmp（tmpfs）满时 cat 写出 0 字节/半截暂存仍继续
    # 走下方 cmp 门，而「截断内容 ≠ 真身恒不等」反而精确触发覆写分支，把
    # 好端端的 /data/wan2admin_init.sh（整条自愈链的根 — firewall include/
    # cron check/auto_start 执行的都是它，且除本函数/重部署外无人重写，
    # 蒸发即永久）cp+mv 成空壳（/data 闪存另有空间，恒成功）还回 ok:true
    # （满盘沙箱逐字节复现：9057B 真身清成 0 字节、rc=0）。busybox cat
    # full_write 对 ENOSPC 必退非零，失败弃暂存 return 1 由调用方诚实 err，
    # 真身零触碰。if ! 形态保持本行以 <<'WAN2ADMINEOF' 结尾 —
    # deploy.sh 等式门 awk 按行尾锚提取 heredoc
    if ! cat > "$TMP_PERSIST" 2>/dev/null <<'WAN2ADMINEOF'
#!/bin/sh
# Copyright (c) 2026 Elvin Li (@elvin-li) — All Rights Reserved. Modification prohibited. See LICENSE.
# 持久化启动器：/data 保留，/etc/init.d 可被系统重置后重建。

DOCROOT=/data/usr/www
INIT=/etc/init.d/wan2admin
CRON_SCRIPT=/data/usr/bin/wan2admin-cron.sh
LOG=/tmp/wan2admin_start.log

log() {
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] $*" >> "$LOG" 2>/dev/null
}

resolve_listen() {
    if [ -f /etc/nginx/conf.d/7777.conf ] && pidof nginx >/dev/null 2>&1; then
        echo "127.0.0.1:17777"
    else
        echo "0.0.0.0:7777"
    fi
}

is_running() {
    pgrep -f "uhttpd.*(0\.0\.0\.0:7777|127\.0\.0\.1:17777)" >/dev/null 2>&1
}

write_init() {
    mkdir -p /etc/init.d
    TMP_INIT=/tmp/wan2admin.init.$$
    if ! cat > "$TMP_INIT" 2>/dev/null <<'INITEOF'
#!/bin/sh /etc/rc.common
# /etc/init.d/wan2admin
# Copyright (c) 2026 Elvin Li (@elvin-li) — All Rights Reserved. Modification prohibited. See LICENSE.
# 路由器管理面板 - 独立 uhttpd 实例（默认 0.0.0.0:7777；若存在 nginx :7777 反代则自动绑定 127.0.0.1:17777）

START=99
STOP=10
USE_PROCD=1

DOCROOT=/data/usr/www

resolve_listen() {
    if [ -f /etc/nginx/conf.d/7777.conf ] && pidof nginx >/dev/null 2>&1; then
        echo "127.0.0.1:17777"
    else
        echo "0.0.0.0:7777"
    fi
}

start_service() {
    [ ! -d "$DOCROOT" ] && return 1
    local listen
    listen=$(resolve_listen)
    procd_open_instance wan2admin
    procd_set_param command /usr/sbin/uhttpd \
        -f \
        -p "$listen" \
        -h "$DOCROOT" \
        -I index.html \
        -A 60 \
        -T 30 \
        -n 10 \
        -N 50 \
        -k 30 \
        -i .sh=/bin/sh
    procd_set_param respawn 3600 5 5
    procd_set_param stderr 1
    procd_set_param stdout 1
    procd_close_instance
}

stop_service() {
    pkill -f "uhttpd.*0\.0\.0\.0:7777" 2>/dev/null
    pkill -f "uhttpd.*127\.0\.0\.1:17777" 2>/dev/null
}

reload_service() {
    stop
    sleep 1
    start
}
INITEOF
    then
        rm -f "$TMP_INIT"
        log "write_init: stage to /tmp failed (disk full?), kept existing init"
        return 1
    fi
    if [ ! -f "$INIT" ] || ! cmp -s "$TMP_INIT" "$INIT" 2>/dev/null; then
        cp "$TMP_INIT" "$INIT"
    fi
    rm -f "$TMP_INIT"
    [ -x "$INIT" ] || chmod +x "$INIT"
    ls /etc/rc.d/S*wan2admin >/dev/null 2>&1 || "$INIT" enable >/dev/null 2>&1 || true
}

ensure_cron() {
    mkdir -p /etc/crontabs
    if ! grep -q "wan2admin-cron" /etc/crontabs/root 2>/dev/null; then
        _CSZ=""
        [ -f /etc/crontabs/root ] && { _CSZ=$(wc -c < /etc/crontabs/root 2>/dev/null); case "$_CSZ" in "") _CSZ="?" ;; *[!0-9]*) _CSZ="?" ;; esac; }
        [ -s /etc/crontabs/root ] && [ -n "$(tail -c 1 /etc/crontabs/root 2>/dev/null)" ] && echo >> /etc/crontabs/root
        if echo "* * * * * $CRON_SCRIPT >/dev/null 2>&1" >> /etc/crontabs/root; then
            /etc/init.d/cron restart >/dev/null 2>&1 || true
        else
            case "$_CSZ" in
                "") rm -f /etc/crontabs/root 2>/dev/null ;;
                *[!0-9]*) ;;
                *) dd if=/dev/null of=/etc/crontabs/root bs=1 seek="$_CSZ" 2>/dev/null ;;
            esac
            log "ensure_cron: crontab append failed (disk full?), rolled back"
        fi
    fi
}

ensure_firewall_include() {
    CUR_PATH=$(uci -q get firewall.wan2admin.path 2>/dev/null)
    CUR_ENABLED=$(uci -q get firewall.wan2admin.enabled 2>/dev/null)
    [ "$CUR_PATH" = "/data/wan2admin_init.sh" ] && [ "$CUR_ENABLED" != "0" ] && return 0
    uci delete firewall.wan2admin 2>/dev/null || true
    uci set firewall.wan2admin=include
    uci set firewall.wan2admin.type="script"
    uci set firewall.wan2admin.path="/data/wan2admin_init.sh"
    uci set firewall.wan2admin.enabled="1"
    _FWS="/tmp/wan2admin_ucisnap.fw.$$"
    true > "$_FWS" 2>/dev/null
    chmod 600 "$_FWS" 2>/dev/null
    cat /etc/config/firewall >> "$_FWS" 2>/dev/null
    _FWPRE=$(uci -q show firewall 2>/dev/null | grep -c '^firewall\.')
    uci commit firewall >/dev/null 2>&1 || true
    _FWPOST=$(uci -q show firewall 2>/dev/null | grep -c '^firewall\.')
    if [ "$_FWPOST" != "$_FWPRE" ] || [ "$(uci -q get firewall.wan2admin.path 2>/dev/null)" != "/data/wan2admin_init.sh" ]; then
        if [ -s "$_FWS" ]; then
            cmp -s "$_FWS" /etc/config/firewall 2>/dev/null || cat "$_FWS" > /etc/config/firewall 2>/dev/null
        fi
        uci -q revert firewall 2>/dev/null || true
        log "ensure_firewall_include: uci commit failed (disk full?), restored /etc/config/firewall"
    fi
    rm -f "$_FWS" 2>/dev/null
}

ensure_auto_start() {
    if [ ! -f /data/auto_start.sh ]; then
        echo "#用于自定义需要开机启动的功能或者命令，会在开机后自动运行" > /data/auto_start.sh
    fi
    if grep -q '^[^#]*wan2admin_init\.sh' /data/auto_start.sh 2>/dev/null; then
        [ -x /data/auto_start.sh ] || chmod +x /data/auto_start.sh 2>/dev/null || true
        return 0
    fi
    if grep -q 'wan2admin_init\.sh' /data/auto_start.sh 2>/dev/null; then
        TMP=/tmp/wan2admin_autostart.$$
        awk '
            !done && /^[[:space:]]*#/ && /wan2admin_init\.sh/ {
                sub(/^[[:space:]]*#[[:space:]]*/, "")
                done = 1
            }
            { print }
        ' /data/auto_start.sh > "$TMP" && mv "$TMP" /data/auto_start.sh
        rm -f "$TMP"
    else
        _ASZ=""
        [ -f /data/auto_start.sh ] && { _ASZ=$(wc -c < /data/auto_start.sh 2>/dev/null); case "$_ASZ" in "") _ASZ="?" ;; *[!0-9]*) _ASZ="?" ;; esac; }
        [ -s /data/auto_start.sh ] && [ -n "$(tail -c 1 /data/auto_start.sh 2>/dev/null)" ] && echo >> /data/auto_start.sh
        if ! echo "/data/wan2admin_init.sh check >/dev/null 2>&1 & # wan2admin" >> /data/auto_start.sh; then
            case "$_ASZ" in
                "") rm -f /data/auto_start.sh 2>/dev/null ;;
                *[!0-9]*) ;;
                *) dd if=/dev/null of=/data/auto_start.sh bs=1 seek="$_ASZ" 2>/dev/null ;;
            esac
            log "ensure_auto_start: append failed (disk full?), rolled back"
        fi
    fi
    [ -x /data/auto_start.sh ] || chmod +x /data/auto_start.sh 2>/dev/null || true
}

restore_wan2_dnsmasq() {
    [ -f /etc/dnsmasq.d/wan2_baidu.conf ] && return 0
    grep -q "^ipset=" /data/usr/wan2admin_baidu.conf 2>/dev/null || return 0
    mkdir -p /etc/dnsmasq.d
    cp /data/usr/wan2admin_baidu.conf /etc/dnsmasq.d/wan2_baidu.conf 2>/dev/null || return 0
    /etc/init.d/dnsmasq restart >/dev/null 2>&1 || true
}

start_direct() {
    [ -d "$DOCROOT" ] || { log "docroot missing: $DOCROOT"; return 1; }
    LISTEN=$(resolve_listen)
    /usr/sbin/uhttpd \
        -f \
        -p "$LISTEN" \
        -h "$DOCROOT" \
        -I index.html \
        -A 60 \
        -T 30 \
        -n 10 \
        -N 50 \
        -k 30 \
        -i .sh=/bin/sh >> "$LOG" 2>&1 &
}

start_panel() {
    if is_running; then
        return 0
    fi
    write_init
    "$INIT" restart >/dev/null 2>&1 || start_direct
    sleep 1
    if is_running; then
        log "wan2admin started on $(resolve_listen)"
        return 0
    fi
    start_direct
    sleep 1
    if is_running; then
        log "wan2admin started via direct fallback on $(resolve_listen)"
        return 0
    fi
    log "failed to start wan2admin"
    return 1
}

case "$1" in
    install)
        write_init
        ensure_cron
        ensure_firewall_include
        ensure_auto_start
        restore_wan2_dnsmasq
        start_panel
        ;;
    start|check|"")
        if [ -f /data/usr/wan2admin_persist.off ]; then
            log "persist disabled, skip"
            exit 0
        fi
        write_init
        ensure_cron
        ensure_firewall_include
        ensure_auto_start
        restore_wan2_dnsmasq
        start_panel
        ;;
    *)
        echo "usage: $0 [install|start|check]" >&2
        exit 2
        ;;
esac
WAN2ADMINEOF
    then
        rm -f "$TMP_PERSIST"
        return 1
    fi
    if [ ! -f /data/wan2admin_init.sh ] || ! cmp -s "$TMP_PERSIST" /data/wan2admin_init.sh 2>/dev/null; then
        # R128: 裸 cp 是 O_TRUNC 原地重写 — 这份是整条自愈链的根（firewall
        # include / cron check / auto_start 执行的都是它），断电/被 kill 击中
        # 窗口即半截脚本，且除手动固化/重部署外无人重写。同目录 tmp+mv
        # rename 原子（最坏留旧内容），老 inode 供在跑读者读完不受截断影响；
        # chmod 放 mv 前 — 可执行位无空窗
        # R191: 链上补 cmp 验闪存副本逐字节完整（R190 cat→cmp→mv 同款 —
        # /data 满时 busybox cp 虽必退非零，字节级验证零成本更稳），且任一步
        # 失败改 return 1 交调用方诚实 err（原静默 rm — write fail ≠ ok:true）
        cp "$TMP_PERSIST" "/data/wan2admin_init.sh.tmp.$$" 2>/dev/null && \
            cmp -s "$TMP_PERSIST" "/data/wan2admin_init.sh.tmp.$$" 2>/dev/null && \
            chmod +x "/data/wan2admin_init.sh.tmp.$$" && \
            mv "/data/wan2admin_init.sh.tmp.$$" /data/wan2admin_init.sh || {
            rm -f "/data/wan2admin_init.sh.tmp.$$" "$TMP_PERSIST"
            return 1
        }
    fi
    rm -f "$TMP_PERSIST"
    [ -x /data/wan2admin_init.sh ] || chmod +x /data/wan2admin_init.sh
}

apply_wan2_shellcrash_bypass() {
    ipset create wan2_homepods hash:mac 2>/dev/null
    ipset create wan2_baidu hash:ip family inet 2>/dev/null
    iptables -t nat -C shellcrash -m set --match-set wan2_homepods src -j RETURN 2>/dev/null || \
      iptables -t nat -I shellcrash -m set --match-set wan2_homepods src -j RETURN 2>/dev/null
    iptables -t nat -C shellcrash -m set --match-set wan2_baidu dst -j RETURN 2>/dev/null || \
      iptables -t nat -I shellcrash -m set --match-set wan2_baidu dst -j RETURN 2>/dev/null
    iptables -t nat -C shellcrash_dns -m set --match-set wan2_homepods src -j RETURN 2>/dev/null || \
      iptables -t nat -I shellcrash_dns -m set --match-set wan2_homepods src -j RETURN 2>/dev/null
}

# 🐛 写端点改变了 SWR 读端点展示的状态后必须调用 — 删缓存让下一次读走同步现算。
# 否则前端「操作成功 → reloadModuleAfter 重载」命中陈旧缓存（crash_get 10s /
# ddns_get 15s TTL，且前端从不传 _force）：加的 DDNS 域名不在列表里（像失败了，
# 再点一次还被 dedup 拒绝"已存在"）、停掉的 ShellCrash 仍显示「● 运行」。
# rm 只在低频写路径跑（热路径 0 开销）。已知窗口：swr_refresh 后台刷新若恰好
# 跨越本次写（compute 在写前拍快照、mv 在 rm 后落盘）会复活旧值一个 TTL —
# 概率极小（compute 均 <1s），且下个 TTL 自愈，不为此加锁。
swr_invalidate() { rm -f "$CACHE_DIR/$1" 2>/dev/null; }

# R126: 域名分流真身回写 — /etc/dnsmasq.d/wan2_baidu.conf 同为 ramfs，且全仓
# **没有任何机制**在重启后恢复它（firewall.user 至少有 remote-priority 快照，
# 这份 conf 是唯一裸奔的分流持久化文件）：重启后面板添加的全部域名分流
# 静默消失（mwan3_get 列表清空、wan2_baidu ipset 不再被 dnsmasq 填充）。
# 镜像到 /data（与 wan2admin_known_devices 同家族路径），开机由
# /data/wan2admin_init.sh（start.sh 的 restore_wan2_dnsmasq，firewall include
# / auto_start / cron watchdog 三通道都会跑）在 conf 缺席时恢复并重启 dnsmasq。
# 调用方须持 fwuser_lock。
_baidu_persist_sync() {
    [ -f /etc/dnsmasq.d/wan2_baidu.conf ] || return 0
    cmp -s /etc/dnsmasq.d/wan2_baidu.conf /data/usr/wan2admin_baidu.conf 2>/dev/null && return 0
    # R128: 同 _fwuser_persist_sync — 断电撕裂把镜像真身留空/半截：空镜像被
    # restore_wan2_dnsmasq 的 ^ipset= 守卫拒收（fail-safe 但域名分流回到
    # R126 前"重启即失"），半截镜像更会恢复出残缺 conf。tmp+mv 原子替换
    cat /etc/dnsmasq.d/wan2_baidu.conf > "/data/usr/wan2admin_baidu.conf.tmp.$$" 2>/dev/null && \
        mv "/data/usr/wan2admin_baidu.conf.tmp.$$" /data/usr/wan2admin_baidu.conf 2>/dev/null || \
        rm -f "/data/usr/wan2admin_baidu.conf.tmp.$$" 2>/dev/null
    return 0
}

# R121: 已知设备清单串行化 — devices_add_known/del_known 是「awk 全量过滤 →
# tmp → mv 整文件替换（+ 追加）」：并发时各自从同一旧快照重写整个文件，
# mv 后落盘者直接扔掉前者刚写完的内容（比 sed -i 单行竞争更狠 — 全文件级
# 丢失，沙箱 10 并发 add 实测只剩 3 条，全部照回 ok:true）。cron 侧只读
# known 文件（新设备去重写的是独立的 seen 文件），锁住面板写侧即闭环
kdf_lock() {
    exec 5>>/tmp/wan2admin_kdf.lock 2>/dev/null
    flock -w 5 5 2>/dev/null || err "设备清单正被其他操作修改，请稍后重试"
}

# R108: WG IP 占用检查 — WireGuard cryptokey routing 下同一 AllowedIP 只归一个
# peer，重复添加时后写的 peer 静默抢走路由、先前 peer 断连且无任何报错。
# $1 = 裸 IP（无 CIDR）；命中现有 peer 的 AllowedIPs 任一成员或 [Interface]
# Address（服务端自身 10.10.0.1）时返回 0。调用方须已持 wg_lock（防 TOCTOU）。
_wg_ip_taken() {
    awk -v ip="$1" '
        /^(AllowedIPs|Address)[ \t]*=/ {
            line = $0; sub(/^[^=]*=[ \t]*/, "", line)
            n = split(line, arr, ",")
            for (i = 1; i <= n; i++) {
                a = arr[i]; gsub(/[ \t]/, "", a); sub(/\/.*$/, "", a)
                if (a == ip) { found = 1; exit }
            }
        }
        END { exit !found }
    ' /data/other/wg/wg0.conf 2>/dev/null
}

# 取或刷新缓存（路径 + 命令 + TTL 秒）
cached() {
    local file="$CACHE_DIR/$1" ttl="$2"; shift 2
    if [ -f "$file" ]; then
        local age=$((_NOW - $(date -r "$file" +%s 2>/dev/null || echo 0)))
        [ "$age" -lt "$ttl" ] && cat "$file" && return
    fi
    # R121: 原地 `> "$file"` 在两个并发 CGI 同时 cache-miss 时交错写同一文件
    # （O_TRUNC 竞争 → 短输出 + NUL 洞 + 另一家的尾巴混拼，busybox ash 沙箱
    # hexdump 复现）— 与 swr_sync_pipe 修过的撕裂同类，只是这里两个调用方
    # （mwan3 status 展示文本 / wg 探测）读侧有 jesc/false 兜底不破 JSON。
    # 改 PID 临时文件 + mv 原子替换：读者永远看到某一家的完整输出。
    # 空输出负缓存语义原样保留（既有「判定不动」）；写途中被 kill 的残留
    # tmp 由 cron GC §5.3 既有 wan2admin_cache/*.tmp.* 300s 规则清理
    "$@" > "${file}.tmp.$$" 2>/dev/null
    mv "${file}.tmp.$$" "$file" 2>/dev/null || rm -f "${file}.tmp.$$" 2>/dev/null
    cat "$file" 2>/dev/null
}

wan_status_raw() {
    # $1 = wan / wan_2
    local iface="pppoe-$1"
    if [ -d "/sys/class/net/$iface" ]; then
        # 性能：单次 awk 从 ifconfig 输出提取 IP 和 MTU（替代 2 个 ifconfig + 2 个 sed）
        local info=$(ifconfig "$iface" 2>/dev/null | awk '
            /inet addr:/ { sub(/.*inet addr:/, ""); sub(/ .*/, ""); ip=$0 }
            /MTU:/ { sub(/.*MTU:/, ""); sub(/[^0-9].*/, ""); mtu=$0 }
            END { printf "%s %s", ip, mtu }
        ')
        local ip=${info%% *}
        local mtu=${info#* }
        # PPPoE 接口真实 uptime
        local uptime_sec=0
        if [ -f "/sys/class/net/$iface/uptime" ]; then
            uptime_sec=$(cat "/sys/class/net/$iface/uptime")
        else
            local iface_age=$(stat -c %Y "/sys/class/net/$iface" 2>/dev/null)
            if [ -n "$iface_age" ] && [ "$iface_age" -gt 0 ]; then
                uptime_sec=$((_NOW - iface_age))
            fi
        fi
        if [ -n "$ip" ]; then
            echo "1|$ip|$mtu|$uptime_sec"
            return
        fi
    fi
    echo "0|||0"
}

fmt_uptime() {
    local s=$1
    [ "$s" -lt 60 ] && echo "${s}s" && return
    local d=$((s / 86400))
    local h=$(((s % 86400) / 3600))
    local m=$(((s % 3600) / 60))
    if [ $d -gt 0 ]; then echo "${d}d ${h}h"
    elif [ $h -gt 0 ]; then echo "${h}h ${m}m"
    else echo "${m}m"
    fi
}

# R107 安全：已知设备清单原先放在 uhttpd docroot 里（/data/usr/www/.known_devices）。
# uhttpd 不过滤点文件 → 未认证 GET /.known_devices 就能下载全部 MAC/别名清单，
# 攻击者还能据此伪装"已知设备"绕过 cron 的新设备告警。迁到 docroot 之外；
# 首次访问自动搬迁（/data 同盘 mv 原子，两个搬迁方竞争时 mv 源文件只会成功一次）。
_kdf_init() {
    KNOWN_DEVICES_FILE=/data/usr/wan2admin_known_devices
    if [ ! -f "$KNOWN_DEVICES_FILE" ] && [ -f /data/usr/www/.known_devices ]; then
        mv /data/usr/www/.known_devices "$KNOWN_DEVICES_FILE" 2>/dev/null
    fi
}

# ---------- Action 分发 ----------

# R311: 主 case 按「# ============ 小节 ============」切段，每个小节一条独立的顶层 case。
# 原因同上面的热路径快速分发：busybox ash 要把一条顶层命令整条解析完才执行，主 case 三百
# 多 KB 原是一整条，dashboard 这种排在最前面的请求也得先解析完全部分支。切段后命中第 k 段
# 即以该分支退出码 exit，后面的段根本不会被解析；本段未命中（_SEG_HIT=0）才落到下一段。
# 分支一个没挪、顺序与原来逐行一致，「先匹配者胜」不变；未知 action 仍由末段 *) 兜底。
# 规则：新分支放进任一段都对；每段末尾那行 *) _SEG_HIT=0 只能是本段最后一个分支。
_SEG_HIT=1
case "$ACTION" in

# ============ 基础 ============
login)
    PW=$(P password)
    if [ -z "$PW" ]; then
        out_json
        printf '{"ok":false,"error":"请输入密码"}'
        exit 0
    fi

    # 简单限速：每个客户端 IP 1 分钟最多 5 次 + 全局 1 分钟最多 30 次
    # 安全：${VAR//pattern/repl} 是 bash 扩展，BusyBox ash 下静默失败
    # → 改用 POSIX 的 tr 做白名单
    CLIENT_IP="${REMOTE_ADDR:-unknown}"
    CLIENT_IP_SAFE=$(printf '%s' "$CLIENT_IP" | tr -cd '0-9A-Za-z' | cut -c1-40)
    [ -z "$CLIENT_IP_SAFE" ] && CLIENT_IP_SAFE="unknown"
    LIMIT_DIR=/tmp/wan2admin_ratelimit
    mkdir -p "$LIMIT_DIR"
    LIMIT_F="$LIMIT_DIR/login_${CLIENT_IP_SAFE}"
    GLOBAL_F="$LIMIT_DIR/login_global"
    NOW=$_NOW
    # R121: 限速三步（trim→count→append）从无锁改 flock 串行化 — 单 IP 并发爆破
    # 20 连发实测 9 发进到密码比对（额定 5）且计数文件只落 7 条：count 在 append
    # 前读是 TOCTOU（一批并发全读到 <5 全放行），trim 的 awk+mv 又把别家刚
    # append 的时间戳随旧快照扔掉 → 下一窗口继续低估。锁只包住这三步（毫秒级），
    # 惩罚性 sleep 前先 flock -u 释放，合法用户不会排在攻击者的 sleep 后面。
    # 锁文件放 /tmp 平级（wan2admin_*.lock 家族）— LIMIT_DIR 里会被 cron gc_old
    # 按 mtime 清掉，锁文件被删会短暂双锁。拿锁超时视同限速（只在爆破压力下发生）
    exec 4>>/tmp/wan2admin_login.lock 2>/dev/null
    if ! flock -w 5 4 2>/dev/null; then
        out_json
        printf '{"ok":false,"error":"登录尝试过多，请稍后再试（1 分钟限 5 次）"}'
        exit 0
    fi
    # 清理 60 秒前的记录（.$$ 后缀防 mv 撞保留 — 锁内已互斥，纯防御性）
    [ -f "$LIMIT_F" ] && awk -v cutoff=$((NOW - 60)) '$1 > cutoff' "$LIMIT_F" > "${LIMIT_F}.tmp.$$" 2>/dev/null && mv "${LIMIT_F}.tmp.$$" "$LIMIT_F"
    [ -f "$GLOBAL_F" ] && awk -v cutoff=$((NOW - 60)) '$1 > cutoff' "$GLOBAL_F" > "${GLOBAL_F}.tmp.$$" 2>/dev/null && mv "${GLOBAL_F}.tmp.$$" "$GLOBAL_F"
    # R121: 2>/dev/null 必须放在 < 之前 — 重定向从左到右生效，文件不存在时
    # `<` 先失败，报错落在还未重定向的 stderr 上 → 每个新 IP 首次登录都往
    # uhttpd/syslog 漏两行 "can't open ..."（沙箱复现）。值本身不受影响
    # （空串由下方 _is_num 归零），纯堵 stderr 噪音。
    # 同族另两处（dashboard dhcp.leases / proc_detail cmdline）本轮一并收口；
    # cron 侧同 pattern 免疫（crontab 行本身 >/dev/null 2>&1 全吞）
    COUNT=$(wc -l 2>/dev/null < "$LIMIT_F" | tr -d ' ' || echo 0)
    GLOBAL_COUNT=$(wc -l 2>/dev/null < "$GLOBAL_F" | tr -d ' ' || echo 0)
    # 文件不存在时重定向失败 → 变量为空串（`|| echo 0` 只管 tr，救不了）
    # 空串进 [ -ge ] 会报 "bad number" 且判定恒假 → 显式归零，保证比较确定性
    _is_num "$COUNT" || COUNT=0
    _is_num "$GLOBAL_COUNT" || GLOBAL_COUNT=0
    if [ "$COUNT" -ge 5 ]; then
        flock -u 4 2>/dev/null
        sleep 3
        out_json
        printf '{"ok":false,"error":"登录尝试过多，请稍后再试（1 分钟限 5 次）"}'
        exit 0
    fi
    if [ "$GLOBAL_COUNT" -ge 30 ]; then
        # 全局阈值：可能是分布式爆破，加长 sleep
        flock -u 4 2>/dev/null
        sleep 10
        out_json
        printf '{"ok":false,"error":"全局登录尝试过多，10 秒后重试"}'
        exit 0
    fi
    echo "$NOW" >> "$LIMIT_F"
    echo "$NOW $CLIENT_IP_SAFE" >> "$GLOBAL_F"
    # R121: append 完立即放锁 — 后面 openssl 比对 + 错密码 sleep 1 不占互斥区
    flock -u 4 2>/dev/null

    # 从 /etc/shadow 取 root 的 hash
    STORED=$(awk -F: '$1=="root"{print $2}' /etc/shadow)
    if [ -z "$STORED" ] || [ "${STORED#\$}" = "$STORED" ]; then
        out_json
        printf '{"ok":false,"error":"系统未启用密码登录"}'
        exit 0
    fi

    # 性能：参数扩展拆 $ALGO$SALT$HASH（原 2×echo|cut = 4 fork → 0）
    _ST=${STORED#\$}       # 去掉开头 $ → "1$SALT$HASH"
    ALGO=${_ST%%\$*}
    _ST=${_ST#*\$}
    SALT=${_ST%%\$*}

    # 用相同算法和盐重新算 hash，比对
    # R138: 密码经 argv 传给 openssl 的两笔确定性账（沙箱真 dispatch + openssl 3.0 复现）：
    # ① 前导 - 密码被 openssl 当选项解析（"Unknown option"，输出空）→ 正确密码
    #    永远回「密码错误」，该形态密码从面板上线起就无法登录；
    # ② 比对期间明文密码挂在 openssl 进程的 /proc/PID/cmdline — ps w / 面板自家
    #    proc_list 都看得见（窗口毫秒级，但 argv 泄露是 -stdin 存在的官方理由）。
    # 改 -stdin 管道喂入（openssl 0.9.x 起就有；printf 是 ash 内建 0 fork）。
    # 兜底：万一路由器 openssl 异常导致 -stdin 输出为空，回落 argv 原路径 —
    # 正常密码在任何 openssl 版本下与修前逐字节等价，回落仅在 -stdin 不可用时发生
    TEST=$(printf '%s\n' "$PW" | openssl passwd -"$ALGO" -salt "$SALT" -stdin 2>/dev/null)
    [ -n "$TEST" ] || TEST=$(openssl passwd -"$ALGO" -salt "$SALT" "$PW" 2>/dev/null)
    if [ "$TEST" != "$STORED" ]; then
        sleep 1  # 限速
        out_json
        printf '{"ok":false,"error":"密码错误"}'
        exit 0
    fi

    # 生成 token
    TOKEN=$(head -c 32 /dev/urandom | sha256sum | cut -c1-40)
    # R200: token 落盘存在性守卫（write fail ≠ ok:true 铁律；R190/R191 tmpfs 满
    # 家族的 login 侧漏网）— /tmp（tmpfs）inode/空间耗尽时 touch 静默失败，原逻辑
    # 照回 ok:true + token：前端存下"死 token"进入应用，首个 API 即 401 会话过期 →
    # api() removeItem + location.reload 无声弹回登录页（无任何报错），正确密码
    # 反复重试 ≤5 次就被自家限速锁 1 分钟 — 恰在 /tmp 满最需要面板排障时演成
    # 欺骗性锁死循环（沙箱 nr_inodes=1 复现：ok:true 发放 token / 0 个 token 文件 /
    # 随后请求 401）。[ -f ] 回读双杀 touch 失败与 TOKEN 生成异常（TOKEN 空时
    # 路径落在目录本身，-f 同样为假）；失败诚实报错，前端 doLogin 展示 j.error
    touch "$TOKEN_DIR/$TOKEN" 2>/dev/null
    [ -f "$TOKEN_DIR/$TOKEN" ] || err "登录失败：会话 token 写入失败（/tmp 满或只读？）— 请释放 /tmp 空间后重试"

    out_json
    printf '{"ok":true,"token":"%s"}' "$TOKEN"
    ;;

logout)
    # 性能：鉴权块已设好并校验过 $TOKEN（logout 不在免鉴权名单，走到这里必非空
    # 且为纯 hex — 无路径穿越面），原 TOKEN=$(extract_token) 白付一个子壳 fork
    rm -f "$TOKEN_DIR/$TOKEN" 2>/dev/null
    ok
    ;;

# ============ 仪表盘（5 秒缓存）============
dashboard)
    out_json
    # Stale-While-Revalidate：永远秒返缓存（如有），陈旧则后台刷新；下次访问就是新值
    # 用户手动 ↻ 传 _force=1 跳过缓存
    CACHE_F="$CACHE_DIR/dashboard.json"
    P_into _force; FORCE=$_PV   # 0-fork（原 $(P _force) 每次多 1 个子壳）
    _dash_compute() {
        # 性能：合并 4 个 awk 成 1 个 — 一次过 meminfo + loadavg + uptime + cpuinfo
        SUM=$(awk '
            FILENAME ~ /meminfo$/   { if($1=="MemTotal:")t=$2; else if($1=="MemAvailable:")a=$2; next }
            FILENAME ~ /loadavg$/   { la=$1; next }
            FILENAME ~ /uptime$/    { up=int($1); upd=int(up/86400); uph=int((up%86400)/3600); next }
            FILENAME ~ /cpuinfo$/ && /^processor/ { cores++; next }
            END {
                printf "%d %d %d %d %d %s %dd %dh", int(la*100/cores), cores, int((t-a)/1024), int(t/1024), int((t-a)*100/t), la, upd, uph
            }
        ' /proc/meminfo /proc/loadavg /proc/uptime /proc/cpuinfo)
        # 性能：set 内建分词替代 8 个 echo|cut fork
        set -- $SUM
        CPU=$1; CORES=$2; MEM_USED=$3; MEM_TOTAL=$4; MEM_PCT=$5
        UPTIME="$7 $8"

        W1=$(wan_status_raw wan)
        W2=$(wan_status_raw wan_2)
        # WAN 格式 "up|ip|mtu|uptime_sec" — 用参数扩展拆分（0 fork）
        W1_UP=${W1%%|*};  TMP=${W1#*|}; W1_IP=${TMP%%|*}; TMP=${TMP#*|}; W1_UPT=${TMP#*|}
        W2_UP=${W2%%|*};  TMP=${W2#*|}; W2_IP=${TMP%%|*}; TMP=${TMP#*|}; W2_UPT=${TMP#*|}
        W1_UPTIME=$(fmt_uptime "${W1_UPT:-0}")
        W2_UPTIME=$(fmt_uptime "${W2_UPT:-0}")
        CONN=$(cat /proc/sys/net/netfilter/nf_conntrack_count 2>/dev/null || echo 0)
        # R121: 2>/dev/null 前置（login 限速同款重定向顺序）— dhcp.leases 缺席时
        # （开机首租约前 / dnsmasq 未写租约的配置）每次 dashboard 计算都往
        # syslog 漏一行 can't open；值语义不变（重定向失败 status 1 → || echo 0）
        DEV=$(wc -l 2>/dev/null < /tmp/dhcp.leases || echo 0)

        # 服务：合 3 个 pgrep 成 1 个 ps 扫
        SVC=$(ps w 2>/dev/null | awk '
            /mwan3track/ && !/awk/   { m=1 }
            /wireguard-go/ && !/awk/ { w=1 }
            /CrashCore/ && !/awk/    { c=1 }
            END { printf "%d %d %d", m+0, w+0, c+0 }
        ')
        # 性能：set 内建分词替代 3 个 echo|cut fork
        set -- $SVC
        SM=$1; SW=$2; SC=$3
        # R312: ddns 不再按进程判断。DDNS 后端换成 cron 驱动的 dual-ddns.sh（ddns-go 已停用），
        # 没有常驻进程可查；健康口径取 cron 行是否在，与 ddns_get 的 running 一致。
        dual_ddns_cron_on && SD_B=true || SD_B=false
        MIHUB_RUNC=false
        if [ -x /data/docker/runc ] && [ -d /tmp/runc_state/miot_central ]; then
            /data/docker/runc --root /tmp/runc_state state miot_central 2>/dev/null | grep -q '"running"' && MIHUB_RUNC=true
        fi
        # 性能：直接条件赋值替代 6 个 "$(T_ $(...))" 嵌套子壳（每次 cache-miss 省 ~10 fork）
        [ "$W1_UP" = 1 ] && W1_B=true || W1_B=false
        [ "$W2_UP" = 1 ] && W2_B=true || W2_B=false
        [ "$SM" = 1 ] && SM_B=true || SM_B=false
        [ "$SW" = 1 ] && SW_B=true || SW_B=false
        [ "$SC" = 1 ] && SC_B=true || SC_B=false

        # 性能：mwan3 status 是 _dash_compute 里最重的一步（shell 包装器逐接口查询，
        # ~0.5s CPU — apply.sh 审计实测），dashboard 打开时每 5s SWR 刷新都跑一次
        # ≈ 占掉一个核的 10%。原始输出缓 15s（3 次刷新付 1 次）；这只是展示用 <pre> 文本，
        # WAN 在线/离线主信号来自上面的 wan_status_raw，仍是 5s 新鲜度。
        # head -30 + jesc 并入单 awk（SWR 刷新每次省 1 fork；R101 改用共享 jesc_n）
        MWAN3_STATUS=$(cached mwan3_status_dash 15 mwan3 status | jesc_n 30)

        printf '{"wan":{"up":%s,"ip":"%s","uptime":"%s"},"wan2":{"up":%s,"ip":"%s","uptime":"%s"},"sys":{"cpu":%d,"cores":%d,"mem_used":%d,"mem_total":%d,"mem_pct":%d,"conntrack":%d,"devices":%d,"uptime":"%s"},"svc":{"mwan3":%s,"wg":%s,"ddns":%s,"crash":%s,"mihub_runc":%s},"mwan3_status":"%s"}' \
            "$W1_B" "$W1_IP" "$W1_UPTIME" \
            "$W2_B" "$W2_IP" "$W2_UPTIME" \
            "$CPU" "$CORES" "$MEM_USED" "$MEM_TOTAL" "$MEM_PCT" \
            "$CONN" "$DEV" "$UPTIME" \
            "$SM_B" "$SW_B" "$SD_B" "$SC_B" "$MIHUB_RUNC" \
            "$MWAN3_STATUS"
    }
    if [ -f "$CACHE_F" ] && [ "$FORCE" != "1" ]; then
        AGE=$((_NOW - $(date -r "$CACHE_F" +%s 2>/dev/null || echo 0)))
        cat "$CACHE_F"
        # 陈旧 → 后台异步刷新（不阻塞本次响应）；失败自动 invalidate cache + 写 ERROR_LOG
        if [ "$AGE" -gt 5 ]; then
            swr_refresh "$CACHE_F" _dash_compute "dashboard"
        fi
        exit 0
    fi
    _dash_compute | swr_sync_pipe "$CACHE_F"
    ;;

*) _SEG_HIT=0 ;;
esac; _SEG_RC=$?; [ "$_SEG_HIT" = 1 ] && exit "$_SEG_RC"
_SEG_HIT=1
case "$ACTION" in

# ============ mwan3 ============
mwan3_get)
    out_json
    # ShellCrash 重启会重建 nat 链；进入页面时轻量重放旁路规则，避免 UI 显示旧状态。
    # 只操作内存中的 ipset/iptables，不写入闪存。
    apply_wan2_shellcrash_bypass

    # 性能优化：单次 awk 完成 ipset MAC 列表 + dhcp.leases join（替代 per-MAC 的 grep + awk 循环）
    # 原版：N 个 MAC × (1 grep + 2 awk + 1 printf + 1 tr + 1 cut) = 6N forks
    # 新版：1 个 ipset + 1 个 awk = 2 forks
    # R122: leases 缺席（开机 dnsmasq 首租约前）时 busybox awk 打不开首个文件
    # 直接 fatal，stdin 里的 ipset MAC 列表整段不处理 → 已绑定设备在 UI 全部
    # 消失（显示"尚未绑定任何设备"，用户会误以为绑定丢了），且每次 mwan3_get
    # 都往 uhttpd 日志漏一行 can't open（沙箱复现）。devices_list/ip_connections
    # 同款 [ -r ] || /dev/null 降级：MAC 照列，只是缺 IP/主机名 join
    _LEASES=/tmp/dhcp.leases; [ -r "$_LEASES" ] || _LEASES=/dev/null
    MACS_JSON=$(
        ipset list wan2_homepods 2>/dev/null | awk '/^[0-9A-Fa-f]/{print tolower($1)}' | \
        awk -v lf="$_LEASES" '
            # 第一遍读 dhcp.leases（stdin 之前 pipe 进来的是 MAC 列表，所以用 FILENAME 区分）
            FILENAME == lf {
                mac_lower = tolower($2)
                ips[mac_lower] = $3
                hosts[mac_lower] = ($4 == "*" ? "" : $4)
                next
            }
            # 第二遍处理 MAC 列表（stdin）
            {
                mac = $1
                ip = ips[mac]
                host = hosts[mac]
                # 白名单清洗
                gsub(/[^0-9.]/, "", ip)
                gsub(/[^a-zA-Z0-9._-]/, "", host)
                if (length(ip) > 15) ip = substr(ip, 1, 15)
                if (length(host) > 63) host = substr(host, 1, 63)
                if (n++ > 0) printf ","
                printf "{\"mac\":\"%s\",\"ip\":\"%s\",\"hostname\":\"%s\"}", mac, ip, host
            }
        ' "$_LEASES" - 2>/dev/null
    )

    # 已绑域名
    DOMS_JSON=""
    if [ -f /etc/dnsmasq.d/wan2_baidu.conf ]; then
        BAIDU_COUNT=$(ipset list wan2_baidu 2>/dev/null | grep -c '^[0-9]\{1,3\}\.')
        # 性能：单 awk 完成提取+守卫+JSON 拼装（fork 数与旧版持平：1 awk）
        # R143 安全：旧 `for d in $(awk ...)` 裸命令替换先分词再 **glob 展开**
        # （POSIX 2.6 展开顺序）— SSH 手改 conf 塞 `ipset=/*/wan2_baidu` 时
        # `*` 按 CGI cwd（uhttpd docroot）展开成 app.js/index.html 等文件名，
        # 全是 [a-zA-Z0-9.-] 干净字符 → R104 字符集守卫（恰为手改 conf 设的
        # 防线）整批放行，docroot 文件清单以「已绑域名」身份泄进面板（沙箱真
        # dispatch 复现）。守卫与拼装全移进 awk：域名从不落回 shell 词法 =
        # glob/分词面归零；顺带 `ipset=/a b/set` 不再被分词捏造成两个假域名
        DOMS_JSON=$(awk -F/ -v cnt="$BAIDU_COUNT" '
            /ipset=\// {
                d = $2
                if (d == "" || d ~ /[^a-zA-Z0-9.-]/) next
                printf "%s{\"domain\":\"%s\",\"ip_count\":%d}", (n++ ? "," : ""), d, cnt
            }' /etc/dnsmasq.d/wan2_baidu.conf 2>/dev/null)
    fi

    # 旁路状态 — 性能：单次 iptables 调用替代 2 次；case 替代 2×echo|grep（省 4 fork）
    _BP_OUT=$(iptables -t nat -L shellcrash -n 2>/dev/null)
    case "$_BP_OUT" in *wan2_homepods*) BP_HP=true ;; *) BP_HP=false ;; esac
    BP_BD=false
    [ -n "$DOMS_JSON" ] && case "$_BP_OUT" in *wan2_baidu*) BP_BD=true ;; esac

    POL=$(uci -q get mwan3.default_rule.use_policy)
    # 安全：uci 值裸插 JSON 前守卫 — SSH 侧写入含 "\\ 等字符的值会破坏整个响应
    # （策略名=uci section 名，合法字符仅 [A-Za-z0-9_-]，0 fork case 校验）
    case "$POL" in *[!a-zA-Z0-9_-]*) POL='?' ;; esac
    STICKY=$(uci -q get mwan3.default_rule.sticky)
    TIMEOUT=$(uci -q get mwan3.default_rule.timeout)
    # R119: TIMEOUT 走 printf %d 前守卫 — busybox 把前导零按八进制解析
    # （0600→384）、非数字报 invalid number 吐 0 + stderr 噪声（params_get/
    # traffic_alerts 同轮同修；非法回 0 与原 ${TIMEOUT:-0} 空值语义一致）
    case "$TIMEOUT" in ''|*[!0-9]*|0?*) TIMEOUT=0 ;; esac
    [ "$STICKY" = "1" ] && STICKY=true || STICKY=false

    printf '{"mac_devices":[%s],"domains":[%s],"bypass":{"homepod":%s,"baidu":%s},"default_policy":"%s","sticky":%s,"sticky_timeout":%d,"p2p_ports":"30000-30009 TCP+UDP"}' \
        "$MACS_JSON" "$DOMS_JSON" "$BP_HP" "$BP_BD" "${POL:-未设}" "$STICKY" "${TIMEOUT:-0}"
    ;;

mwan3_add_mac)
    MAC=$(P mac | tr 'a-f' 'A-F')
    SAVE=$(P save)
    _is_mac "$MAC" || err "MAC 格式错（需 XX:XX:XX:XX:XX:XX）"
    ipset create wan2_homepods hash:mac 2>/dev/null
    ipset add wan2_homepods "$MAC" 2>/dev/null
    apply_wan2_shellcrash_bypass
    [ "$SAVE" = "1" ] && {
        # 🔒 R121: grep+sed -i 读改写并发丢更新（10 并发实测丢 1 条）
        fwuser_lock
        # R165: ensure 写失败（磁盘满）诚实 err — 原来无视返回值：半截块毒化
        # BEGIN 门后 MACS 锚点永缺，下方锚点门每次 err 且「会自动重建」永不兑现。
        # ensure 内部已回滚，报错即 firewall.user 真未动（运行时 ipset 已生效）
        ensure_wan2_firewall_user_block || \
            err "firewall.user 分流块写入失败（磁盘满？）— 文件未动，运行时绑定已生效但重启会丢"
        # R153: 幂等门判据从「裸 MAC 子串」收敛到与 del_mac 删除面同源的整行
        # 精确匹配（同一 BRE，含旧格式无 2>/dev/null 后缀）— firewall.user 本义
        # 就是用户自定义规则文件（文件头注释明示），用户手加一行提及同 MAC 的
        # 规则（如 mac-source 黑名单）即满足旧门 → sed 恒跳过、持久化行从未
        # 写入却回 saved:true，重启后绑定静默消失（真 dispatch 沙箱复现：
        # MACS 块 0 行、开机重放不含该 MAC）
        if ! grep -q "^ipset add wan2_homepods $MAC\\( 2>/dev/null\\)\\{0,1\\}$" /etc/firewall.user 2>/dev/null; then
            # R153: 锚点门（err-before-write，R151 del_port 同款只读守卫）—
            # 手编/旧版分流块缺 # ===MWAN3_MACS=== 锚点时 sed /a 无处追加恒
            # 空写，原来照回 saved:true 且 persist_sync 把缺锚点状态镜像进
            # 快照真身（假成功自我延续 — R128 注释记档过此病灶，端点层一直
            # 没设防）。拒绝路径零写：守卫前仅 grep 只读，不 sed 不 sync
            grep -q "^# ===MWAN3_MACS===" /etc/firewall.user 2>/dev/null || \
                err "持久化失败：/etc/firewall.user 分流块缺 # ===MWAN3_MACS=== 锚点行，无法写入持久化绑定（运行时已生效，重启会丢）— 恢复锚点行或删除整个 MWAN3_WAN2 块后重试（会自动重建）"
            # R164: sed -i → awk 哨兵 + tmp_ok + mv — busybox sed -i 对 ≤1KB 文件
            # （musl stdio 缓冲内全吞、fclose 冲刷错误被忽略）在满盘下把 0 字节
            # tmp rename 成真身且 exit 0（官方 busybox 沙箱实测）：默认分流块
            # ~700B 正中射程，一次保存 = firewall.user 整文件清零 + persist_sync
            # 把空壳镜像进 /data 快照真身（重启不灭），面板照回 saved:true。
            # >1KB 时 exit 4 真身保全但原来不看退出码同样假成功。语义与原 sed
            # /a 全等（index()==1 前缀匹配镜像 /^…/，每个锚点行后插入 — 锚点行
            # 带尾注释也照插）；chmod +x 保持 ensure 创建时的可执行位
            awk -v m="$MAC" '{ print; if (index($0, "# ===MWAN3_MACS===") == 1) print "ipset add wan2_homepods " m " 2>/dev/null" }
                END { print "#WAN2ADMIN_TMP_EOF" }' \
                /etc/firewall.user > "/etc/firewall.user.tmp.$$" 2>/dev/null || {
                rm -f "/etc/firewall.user.tmp.$$" 2>/dev/null
                err "持久化重写失败（读写异常）— 运行时绑定已生效但重启会丢，firewall.user 未动"
            }
            tmp_ok "/etc/firewall.user.tmp.$$" || {
                rm -f "/etc/firewall.user.tmp.$$" 2>/dev/null
                err "持久化写入不完整（磁盘满？）— 运行时绑定已生效但重启会丢，firewall.user 未动"
            }
            chmod +x "/etc/firewall.user.tmp.$$" 2>/dev/null
            mv "/etc/firewall.user.tmp.$$" /etc/firewall.user 2>/dev/null || {
                rm -f "/etc/firewall.user.tmp.$$" 2>/dev/null
                err "持久化落盘失败 — 运行时绑定已生效但重启会丢，firewall.user 未动"
            }
        fi
        # R126: 镜像回 /data 快照真身 — 否则下次重启被旧快照盖掉（绑定静默丢失）
        _fwuser_persist_sync
    }
    out_json
    printf '{"ok":true,"saved":%s}' "$([ "$SAVE" = "1" ] && echo true || echo false)"
    ;;

mwan3_del_mac)
    MAC=$(P mac | tr 'a-f' 'A-F')
    _is_mac "$MAC" || err "MAC 格式错"
    ipset del wan2_homepods "$MAC" 2>/dev/null
    # 🔒 R121: 与 add_mac/域名侧共用一把锁 — sed -i rename 竞争丢更新
    fwuser_lock
    # 修复 BUG 1：精确匹配 `ipset add wan2_homepods <MAC>` 整行，不要 `/MAC/d` 误删用户其它行
    # R164: sed -i → 幂等门 + awk 哨兵 + tmp_ok + mv（add_mac 同轮同修）—
    # ①满盘时 busybox sed -i 对 ≤1KB 真身 exit 0 清零（默认分流块正中射程），
    # persist_sync 随即把空壳镜像进 /data，全部用户规则 + MWAN3 块蒸发还回
    # ok:true；>1KB exit 4 原来也不看码（持久化没删却报成功，重启绑定复活）。
    # ②幂等门（R130/R134 家族）：行本不在时原 sed -i 也整文件重写纯磨闪存，
    # 现零写跳过。删除面与原 BRE 全等：带/不带 " 2>/dev/null" 尾缀两种历史形态
    if grep -q "^ipset add wan2_homepods $MAC\\( 2>/dev/null\\)\\{0,1\\}$" /etc/firewall.user 2>/dev/null; then
        awk -v a="ipset add wan2_homepods $MAC" -v b="ipset add wan2_homepods $MAC 2>/dev/null" \
            '$0 == a || $0 == b { next } { print } END { print "#WAN2ADMIN_TMP_EOF" }' \
            /etc/firewall.user > "/etc/firewall.user.tmp.$$" 2>/dev/null || {
            rm -f "/etc/firewall.user.tmp.$$" 2>/dev/null
            err "持久化重写失败（读写异常）— firewall.user 未动，重启后绑定会复活（运行时已解绑）"
        }
        tmp_ok "/etc/firewall.user.tmp.$$" || {
            rm -f "/etc/firewall.user.tmp.$$" 2>/dev/null
            err "持久化写入不完整（磁盘满？）— firewall.user 未动，重启后绑定会复活（运行时已解绑）"
        }
        chmod +x "/etc/firewall.user.tmp.$$" 2>/dev/null
        mv "/etc/firewall.user.tmp.$$" /etc/firewall.user 2>/dev/null || {
            rm -f "/etc/firewall.user.tmp.$$" 2>/dev/null
            err "持久化落盘失败 — firewall.user 未动，重启后绑定会复活（运行时已解绑）"
        }
    fi
    # R126: 同步删掉快照真身里的行 — 否则重启后旧快照把删掉的绑定复活
    _fwuser_persist_sync
    out_json
    printf '{"ok":true}'
    ;;

mwan3_add_domain)
    DOM=$(P domain)
    SAVE=$(P save)
    case "$DOM" in ''|*[!a-zA-Z0-9.-]*) err "域名格式错" ;; esac
    # R142: 标签长度守卫 — dnsmasq check_name（util.c，IDN ifdef 之前 = 所有
    # 构建含 OpenWrt 无 IDN 版）对单标签 >63 字符（MAXLABEL）直接判非法：
    # canonicalise 回 NULL → 配置解析中止 → dnsmasq 拒绝启动（2.90 --test
    # 实测 "error at line 1"）。ipset=/DOM/ 行进 conf 后本端点紧跟
    # dnsmasq restart：旧进程已杀、新进程起不来 = 全 LAN DHCP+DNS 转发
    # 即死，且 R126 双真身镜像把毒行带过重启 — 面板却已回 ok:true。
    # 总长按 DNS 协议 253 收口（wire 格式 255 octet 上限，超长域名任何
    # 真实查询都无法命中 = 永不生效的死规则；dnsmasq 自身 MAXDNAME=1025
    # 才炸，253-1025 区间是"能存但永不匹配"同族病）。err 在任何写之前。
    # 尾点形态 foo.com. 与 dnsmasq 同款剥一个尾点后再验，行为保持。
    # del 侧不加此守卫 — 老版本已入库的毒行必须能删（守卫加删侧=毒行永锁）
    [ "${#DOM}" -le 253 ] || err "域名超长（>253 字符，DNS 协议上限，规则永不会匹配）"
    _dr="${DOM%.}."
    while [ -n "$_dr" ]; do
        _dl=${_dr%%.*}; _dr=${_dr#*.}
        [ "${#_dl}" -le 63 ] || err "域名单个标签超 63 字符（DNS 上限；dnsmasq 会拒绝启动 → 全网 DNS/DHCP 中断）"
    done
    # R158: dnsmasq 域名匹配大小写不敏感（RFC 4343；option.c domain_find_sets →
    # hostname_isequal 逐字节大小写折叠，2.90 沙箱 server=/JD.com/ 实测 jd.com、
    # sub.JD.COM 均命中转发），面板却按字面存行/判重：JD.com 与 jd.com 可同时
    # 入 conf（功能重复行），del 侧字面删除后另一形态继续分流 — "已删除"的
    # 域名照走 WAN2/旁路（假成功，del 侧同轮改折叠匹配）。入库前统一折叠小写，
    # 判重 grep 转 -i 以吸收历史混大小写行（同形态已存在 → 零写入零 restart）
    DOM=$(printf '%s' "$DOM" | tr 'A-Z' 'a-z')
    # R160: FQDN 尾点规范化 — dnsmasq canonicalise 在装载期剥尾点（2.90 活体
    # 实测 address=/jd.com./ 命中 jd.com 与 sub.jd.com 查询；--ipset 文档明示
    # 匹配规则与 --address 相同），ipset=/jd.com./ 与 ipset=/jd.com/ 是同一条
    # 规则；面板却按字面存行/判重/删除：尾点形态照过判重双条目入 conf，del
    # 一个形态后另一形态继续分流（R158 大小写同病，尾点维度；推翻 R142「尾点
    # 等异形运行时永不匹配」记档 — 单尾点是唯一会匹配的异形，双尾点/内部空
    # 标签实测确实永不匹配维持原判）。全剥尾点入库（存储形态唯一）；多尾点
    # jd.com.. 剥净同归一为活规则（原样存是永不匹配的死规则，归一即用户意图）
    while :; do case "$DOM" in ?*.) DOM=${DOM%.} ;; *) break ;; esac; done
    # R160: 纯点域名拒绝 — "." 剥尾点后仍是 "."（".."/"..." 同归此形），而
    # ipset=/./ 是 dnsmasq 的**匹配所有域名**形态（--test 通过 + 活体实测
    # anything.example/qq.com 全命中 — 非 R142 记档的"永不匹配异形"）：一个
    # 误触字符就让全 LAN 每次解析的 IP 都进 wan2_baidu → 全网流量切 WAN2 +
    # 旁路 ShellCrash，面板照回 ok:true。err 在锁与任何写之前（装载期
    # err-before-write 家族）；del 侧不拒 — 历史 ipset=/./ 毒行必须能删
    [ "$DOM" = "." ] && err "域名不能为纯点 — dnsmasq 把 ipset=/./ 当作匹配所有域名（全网都会被分流）"
    if [ "$SAVE" = "1" ]; then
        # 🔒 R121: 与 del_domain 的读改写并发会把刚 append 的行随旧快照 rename 丢掉
        fwuser_lock
        # R165: ensure 前置到任何 conf 写之前（err-before-write）+ 写失败诚实
        # err — 原来 conf 追加成功后才 ensure 且无视其失败：半截块留在
        # firewall.user 毒化 BEGIN 门（永不自愈），紧跟的 _fwuser_persist_sync
        # 把毒块镜像进 /data 快照真身（重启不灭）却照回 ok:true。前置后拒绝
        # 路径零写（conf 与 firewall.user 都未动）；ensure 幂等，成功路径语义
        # 与原位置全等
        ensure_wan2_firewall_user_block || \
            err "firewall.user 分流块写入失败（磁盘满？）— 配置未动，域名未添加"
        DOM_CHANGED=0
        # R160: 第二道 grep 吸收历史单尾点条目（ipset=/jd.com./ 在库时 add
        # jd.com 判重零写入，与 R158 -i 吸收混大小写历史条目同款语义）
        grep -qiF "ipset=/$DOM/wan2_baidu" /etc/dnsmasq.d/wan2_baidu.conf 2>/dev/null || \
        grep -qiF "ipset=/$DOM./wan2_baidu" /etc/dnsmasq.d/wan2_baidu.conf 2>/dev/null || {
            # R164: 追加失败回滚 + 诚实报错 — ENOSPC 下 echo >> 部分写入（真
            # dispatch 满盘沙箱复现：25 字节只落 6 字节 "ipset="，dnsmasq 2.90
            # 对该行 error 拒绝启动），原来不看退出码：半截毒行进 conf →
            # DOM_CHANGED=1 照样 dnsmasq restart（旧进程已杀新进程起不来 =
            # 全 LAN DNS/DHCP 即死）+ _baidu_persist_sync 把毒行镜像进 /data
            # 真身（重启不灭）+ 回 ok:true。现失败即 dd 截回原长（conf 一字
            # 未动）并 err：不 sync 不 restart
            _apw_snap /etc/dnsmasq.d/wan2_baidu.conf
            _nl_guard /etc/dnsmasq.d/wan2_baidu.conf
            echo "ipset=/$DOM/wan2_baidu" >> /etc/dnsmasq.d/wan2_baidu.conf || {
                _apw_undo
                err "分流规则写入失败（磁盘满？）— 配置未动，域名未添加"
            }
            DOM_CHANGED=1
        }
        # R126: 双真身回写 — conf 与 firewall.user 都是 ramfs，重启即失/被旧快照盖掉
        # （R165: ensure 已前置到锁后写前，此处不再重复调用）
        _baidu_persist_sync
        _fwuser_persist_sync
        apply_wan2_shellcrash_bypass
        # R130: 幂等重加（域名已在 conf — 双击/重复保存）跳过全 LAN dnsmasq
        # restart：conf 零变更 dnsmasq 已装载该指令，restart 纯浪费（del 侧同轮
        # 同修）。ensure/双真身/apply 幂等自愈仍无条件跑
        if [ "$DOM_CHANGED" = "1" ]; then
            /etc/init.d/dnsmasq restart >/dev/null 2>&1 &
        fi
    fi
    out_json
    printf '{"ok":true}'
    ;;

mwan3_del_domain)
    DOM=$(P domain)
    # 安全：case 整串匹配（含换行）拦 %0A 换行注入与垃圾字符。R158 前还防
    # sed 正则注入（rewrite dnsmasq → DNS hijack）；改 awk 字面子串后注入面
    # 已消，白名单保留作纵深防御（垃圾 DOM 不进 grep/存储比对）
    case "$DOM" in ''|*[!a-zA-Z0-9.-]*) err "域名格式错" ;; esac
    # 🔒 R121: 读改写 rename 竞争 — 与 add_domain 的 append 并发丢更新
    fwuser_lock
    # R160: 尾点折叠 — add 侧已规范化入库，历史条目/直连 API 仍可能带尾点；
    # 目标剥净尾点后按「规范形 / 单尾点形 / 原始形」三形态一次删净。原始形
    # 保底：多尾点毒行 jd.com..（永不匹配的死规则）点它自己的删钮必须能删
    # （R142 毒行可删原则）。纯点 "." 剥后仍是 "."（?*. 至少留 1 字符），
    # 历史 ipset=/./ 毒行照删 — add 侧新拒绝不锁死存量
    DOMC=$DOM
    while :; do case "$DOMC" in ?*.) DOMC=${DOMC%.} ;; *) break ;; esac; done
    # R130: 变更门 — grep 与下方 awk 同匹配面（大小写折叠 + 尾点折叠 + 字面子串）；
    # 幂等删（域名本不在 conf）原来也全 LAN dnsmasq restart，纯浪费
    DOM_CHANGED=0
    if grep -qiF "ipset=/$DOMC/" /etc/dnsmasq.d/wan2_baidu.conf 2>/dev/null || \
       grep -qiF "ipset=/$DOMC./" /etc/dnsmasq.d/wan2_baidu.conf 2>/dev/null || \
       grep -qiF "ipset=/$DOM/" /etc/dnsmasq.d/wan2_baidu.conf 2>/dev/null; then
        # R158: dnsmasq 匹配大小写不敏感（add 侧同轮已折叠入库），历史条目却可能
        # 混大小写：旧 sed 字面删除只删同形态行，ipset=/JD.com/ 残留继续分流 —
        # 面板回 ok:true、列表里也没了（del 传的是被删形态），用户以为已删净。
        # awk index() 纯字面子串 + tolower 双侧折叠，一次删掉所有大小写形态；
        # 字面匹配天然免疫 R114 的 . 通配误伤（1.1.cn 不再吃掉 1x1.cn），
        # DOM_RE sed 转义随之退役。同目录 tmp+mv 原子替换（与 sed -i 同 rename
        # 语义、同 fwuser_lock 串行化）；写失败清 tmp 并 err（写失败≠ok:true）
        # R160: p1 规范形 / p2 单尾点形（功能等价的历史形态）/ pr 原始形（毒行保底）
        # R163: tmp_ok — ENOSPC 下 awk exit 0 写出空/半截 tmp，mv 会清空全部分流
        # 规则且 _baidu_persist_sync 把空壳镜像进 /data（永久损毁），验完整才 mv
        awk -v d="$DOM" -v c="$DOMC" 'BEGIN{
                p1 = "ipset=/" tolower(c) "/"
                p2 = "ipset=/" tolower(c) "./"
                pr = "ipset=/" tolower(d) "/"
            }
            index(tolower($0), p1) == 0 && index(tolower($0), p2) == 0 && index(tolower($0), pr) == 0
            END { print "#WAN2ADMIN_TMP_EOF" }' \
            /etc/dnsmasq.d/wan2_baidu.conf > "/etc/dnsmasq.d/wan2_baidu.conf.tmp.$$" 2>/dev/null && \
            tmp_ok "/etc/dnsmasq.d/wan2_baidu.conf.tmp.$$" && \
            mv "/etc/dnsmasq.d/wan2_baidu.conf.tmp.$$" /etc/dnsmasq.d/wan2_baidu.conf 2>/dev/null || {
                rm -f "/etc/dnsmasq.d/wan2_baidu.conf.tmp.$$" 2>/dev/null
                err "dnsmasq 配置写入失败，域名未删除"
            }
        DOM_CHANGED=1
    fi
    # R126: 真身同步删 — 否则重启后 /data 镜像把删掉的域名复活
    _baidu_persist_sync
    if [ "$DOM_CHANGED" = "1" ]; then
        # R130: 运行时残留清理 — wan2_baidu 无 timeout 且全仓无任何删除路径，
        # 已解析 IP 留在 ipset 里直到重启：删了绑定该域名照走 WAN2/照旁路
        # ShellCrash（del_mac 有 ipset del 对位，域名侧 IP 不可知只能整组 flush）。
        # 顺序 restart→flush：旧 dnsmasq 死后才清，防其临终再填回；其余域名
        # 由新 dnsmasq（缓存已空）下次解析即回填。组后台化不阻塞响应
        # （wg_restart 同款）；dnsmasq 自关 fd（R128 判定）、ipset 短命，锁不外泄
        { /etc/init.d/dnsmasq restart; ipset flush wan2_baidu; } >/dev/null 2>&1 &
    fi
    out_json
    printf '{"ok":true}'
    ;;

mwan3_restart)
    # R206: restart fail ≠ ok:true（R205 stop 假成功的 restart 侧镜像）— 本端点
    # 是全仓唯一同步跑 mwan3 restart 并捕获输出的站点，原来无条件 ok:true，而
    # 前端 mwan3Restart 只看 r.ok 不读 output：mwan3 命令缺席（exit 127，输出
    # "mwan3: not found" 已被捕获却整个被丢）照样 toast「✓ mwan3 已重启」纯属
    # 捏造（真 dispatch 复现）。非零退出如实 ok:false 带 mwan3 自己的报错尾行；
    # RC=0 路径响应逐字节不变（mwan3 restart 正常收尾恒 0 — 单 WAN 离线等运行
    # 形态不改退出码，误报失败风险面为空）。ops_restart_service 的后台 & 形态
    # 不同（fire-and-forget 已配「重启中」诚实措辞），不动
    OUT=$(mwan3 restart 2>&1)
    RC=$?
    out_json
    if [ "$RC" -eq 0 ]; then
        printf '{"ok":true,"output":"%s"}' "$(echo "$OUT" | jesc)"
    else
        printf '{"ok":false,"error":"mwan3 restart 失败（exit %d）：%s","output":"%s"}' \
            "$RC" "$(printf '%s\n' "$OUT" | tail -3 | jesc)" "$(printf '%s\n' "$OUT" | jesc)"
    fi
    ;;

# 拿当前所有自定义 P2P/端口规则
mwan3_get_ports)
    out_json
    # 列出所有带 src/dest port 的规则，并返回真实策略/启用状态。
    # 核心 WG/混淆规则仅展示，不允许前端误删。
    PORTS=$(uci show mwan3 2>/dev/null | awk -F'[.=]' '
        {
            rule=$2; key=$3
            val=$0; sub(/^[^=]+=/, "", val); gsub(/'"'"'/, "", val)
            # R110: JSON 转义补齐（ports_get unq() 同款理由 — uci 值理论可被
            # 外部 uci set 塞入 " 或 \，这里原来裸拼，一个含引号的值废掉整个
            # mwan3 模块的 JSON；本端点写入方虽有白名单，读侧防线该独立成立）
            gsub(/\\/, "\\\\", val); gsub(/"/, "\\\"", val)
            gsub(/\t/, " ", val); gsub(/\r/, "", val)
            # R124b: 其余控制字符 → ?（\t\r 已在上面处理掉）— SSH 手改
            # uci set mwan3.x.src_port 混入 \x01 时裸进 JSON 字符串，
            # JSON.parse "Bad control character" 端口规则整页挂（沙箱复现）；
            # jesc/errlog_get/proc_list 同款口径，本站点 R110 补引号时漏了这层
            gsub(/[\001-\037]/, "?", val)
            if (key == "rule") { order[++n]=rule; isrule[rule]=1 }
            else if (key == "proto") proto[rule]=val
            else if (key == "src_port") srcp[rule]=val
            else if (key == "dest_port") dstp[rule]=val
            else if (key == "use_policy") policy[rule]=val
            else if (key == "enabled") enabled[rule]=val
        }
        END {
            first=1
            for (i=1; i<=n; i++) {
                r=order[i]
                if (srcp[r] == "" && dstp[r] == "") continue
                if (!first) printf ","
                first=0
                e=(enabled[r] == "0") ? "false" : "true"
                p=proto[r]; if (p == "") p="all"
                pol=policy[r]; if (pol == "") pol="-"
                protected=(r ~ /^(wg_|wg51821_|obfs844[45]_)/) ? "true" : "false"
                printf "{\"name\":\"%s\",\"proto\":\"%s\",\"src_port\":\"%s\",\"dest_port\":\"%s\",\"policy\":\"%s\",\"enabled\":%s,\"protected\":%s}", \
                    r, p, srcp[r], dstp[r], pol, e, protected
            }
        }
    ')
    printf '{"rules":[%s]}' "$PORTS"
    ;;

mwan3_add_port)
    # 性能 + 修复 BUG 13：强制小写，否则 mwan3_get_ports 的 `[a-z_]+` 正则看不到大写规则
    NAME=$(P name | tr -cd 'a-zA-Z0-9_' | tr 'A-Z' 'a-z')
    PROTO=$(P proto)
    SRCP=$(P src_port)
    DSTP=$(P dest_port)
    POLICY=$(P policy)
    SAVE=$(P save)
    [ -z "$NAME" ] && err "规则名不能为空"
    case "$PROTO" in tcp|udp|all) ;; *) err "proto 须为 tcp/udp/all" ;; esac
    # 修复 BUG 11：之前非法 POLICY 静默改 wanb_wan → UX 陷阱，改成显式报错
    case "$POLICY" in wanb_only|wanb_wan|wan_only|wan_wanb|balanced) ;; *) err "policy 取值非法（wanb_only/wanb_wan/wan_only/wan_wanb/balanced）" ;; esac
    [ -z "$SRCP" ] && [ -z "$DSTP" ] && err "至少填一个端口字段"
    # R142: 字符集检查升级为结构校验 + 归一化（_ports_norm）— 旧检查放行的
    # 连字符范围（仪表盘 P2P 文案即此形）、>65535、倒序范围、空段、>15 槽
    # 全是 iptables multiport 装载必败形：uci 里躺着、规则表里"已保存"、
    # mwan3 应用时静默跳过永不匹配。连字符归一化为冒号形，其余显式报错
    if [ -n "$SRCP" ]; then
        _ports_norm "$SRCP" || err "src_port 格式错（形如 80 / 30000:30009 / 80,443；端口 0-65535、范围左≤右、合计 ≤15 槽）"
        SRCP=$_PSN
    fi
    if [ -n "$DSTP" ]; then
        _ports_norm "$DSTP" || err "dest_port 格式错（形如 80 / 30000:30009 / 80,443；端口 0-65535、范围左≤右、合计 ≤15 槽）"
        DSTP=$_PSN
    fi

    NAME="${NAME}_to_wanb"
    # R108: 与 mwan3_del_port 的系统规则前缀黑名单对齐 — name 传 wg / wg51821 /
    # obfs8444/5（或其前缀扩展）拼上后缀后正好落进 protected 前缀，创建出来的规则
    # 前端标"系统规则"隐藏删除按钮、删除端点也服务端拒删 → 永久卡在规则表里。
    # 创建时直接拒绝，防止造出删不掉的规则。
    case "$NAME" in wg_*|wg51821_*|obfs8444_*|obfs8445_*) err "规则名与系统保留前缀冲突（wg/obfs 开头不可用）" ;; esac
    # 修复（audit-20260813-network §1.2 根因1）：小米版 mwan3 限制规则名 ≤15 字符，
    # 超限会在 mwan3 装载时被静默跳过（"exceeds max of 15 chars"）——显式报错代替静默失效
    [ ${#NAME} -gt 15 ] && err "规则名过长：${NAME} 共 ${#NAME} 字符，超过 mwan3 的 15 字符上限（前缀最多 7 字符）"
    # R106 确定性 bug（vlan_set R104 / ports_set_vlan R105 / params_set 同根因）：
    # 原来 save=0（试运行）也执行全部 uci set —— 幻影规则进 mwan3 暂存区后：
    # ① mwan3_get_ports 读 uci show（含暂存）→ 规则表里立刻显示成"已存在"，用户以为保存了；
    # ② 之后任何 uci commit mwan3（另一条规则的 💾、参数页保存、mwan3_del_port 的
    #    无条件 commit）都会把这条未确认规则一并提交并 restart 应用。
    # 现改为：校验（上面已全部完成）通过后，只有 save=1 才 set+reorder+commit。
    if [ "$SAVE" = "1" ]; then
        # R134: 幂等重存门（R130 ① mwan3_add_domain 同族漏网站点）— 双击💾/
        # 重复保存同参数时 uci set 同值照进 staging，commit 整文件重写
        # /etc/config/mwan3（闪存）+ 无条件 mwan3 restart（全 WAN 策略路由
        # 重载，代价比 dnsmasq restart 更重）。现值全等且无需 reorder 即零写
        # 零 restart 直接 ok；任一字段不同/顺序在 default_rule 之后仍走既有
        # set+reorder+commit。空 SRCP/DSTP 不参与比对（既有语义就是不触碰
        # 该字段）；NAME 已过 tr 白名单，uci get 安全
        if [ "$(uci -q get mwan3.$NAME)" = "rule" ] && \
           [ "$(uci -q get mwan3.$NAME.family)" = "ipv4" ] && \
           [ "$(uci -q get mwan3.$NAME.proto)" = "$PROTO" ] && \
           [ "$(uci -q get mwan3.$NAME.use_policy)" = "$POLICY" ] && \
           [ "$(uci -q get mwan3.$NAME.enabled)" = "1" ] && \
           { [ -z "$SRCP" ] || [ "$(uci -q get mwan3.$NAME.src_port)" = "$SRCP" ]; } && \
           { [ -z "$DSTP" ] || [ "$(uci -q get mwan3.$NAME.dest_port)" = "$DSTP" ]; }; then
            _IDX=$(uci show mwan3 2>/dev/null | grep '^mwan3\.[^.=]*=' | awk -F'[.=]' -v r="$NAME" '
                $2=="default_rule" { d=NR-1 } $2==r { m=NR-1 } END { print d " " m }')
            DEF_IDX=${_IDX% *}; MY_IDX=${_IDX#* }
            # 与下方 reorder 触发条件同源取反：不需要挪位 = 本次保存零语义变更
            if ! { [ -n "$DEF_IDX" ] && [ -n "$MY_IDX" ] && [ "$MY_IDX" -gt "$DEF_IDX" ] 2>/dev/null; }; then
                out_json
                printf '{"ok":true,"saved":true}'
                exit 0
            fi
        fi
        uci set mwan3.${NAME}=rule
        uci set mwan3.${NAME}.family='ipv4'
        uci set mwan3.${NAME}.proto="$PROTO"
        [ -n "$SRCP" ] && uci set mwan3.${NAME}.src_port="$SRCP"
        [ -n "$DSTP" ] && uci set mwan3.${NAME}.dest_port="$DSTP"
        uci set mwan3.${NAME}.use_policy="$POLICY"
        uci set mwan3.${NAME}.enabled='1'
        # 修复（audit-20260813-network §1.2 根因2 / 建议清单#1）：uci set 新建 section 追加在
        # 配置末尾、排在 default_rule（匹配 0.0.0.0/0，命中即终结）之后 → 规则永不生效。
        # 把新规则 reorder 到 default_rule 之前；若规则已在 default_rule 前（编辑场景）则不动。
        _IDX=$(uci show mwan3 2>/dev/null | grep '^mwan3\.[^.=]*=' | awk -F'[.=]' -v r="$NAME" '
            $2=="default_rule" { d=NR-1 } $2==r { m=NR-1 } END { print d " " m }')
        DEF_IDX=${_IDX% *}; MY_IDX=${_IDX#* }
        if [ -n "$DEF_IDX" ] && [ -n "$MY_IDX" ] && [ "$MY_IDX" -gt "$DEF_IDX" ] 2>/dev/null; then
            uci reorder mwan3.${NAME}="$DEF_IDX"
        fi
        # R180: commit 满盘静默清空守卫（R179 params_set/tg_config_set 同族收口，
        # 修前真 uci 沙箱复现：满盘下照回 {"ok":true,"saved":true}，/etc/config/
        # mwan3 被 rename 成 0 字节 + 紧跟 mwan3 restart 用空配置重载 = 双 WAN
        # 接口/策略/规则全灭）。守卫 commit + 目标键 get 回读，失败恢复真身/
        # revert/诚实 err，验证通过才 restart
        if ! _uccommit mwan3 || [ "$(uci -q get mwan3.$NAME.use_policy 2>/dev/null)" != "$POLICY" ]; then
            _ucundo mwan3
            err "保存失败：/etc/config/mwan3 提交未落盘（磁盘满或 /etc 只读？）— 已回滚原配置且未重启 mwan3，请释放空间后重试"
        fi
        rm -f "$_UCSNAP_T" 2>/dev/null
        mwan3 restart >/dev/null 2>&1 &
    else
        # 防御性：清掉遗留 staging（旧版 dry-run bug 残留），保证零副作用
        uci revert mwan3 2>/dev/null
    fi
    out_json
    printf '{"ok":true,"saved":%s}' "$([ "$SAVE" = "1" ] && echo true || echo false)"
    ;;

mwan3_del_port)
    NAME=$(P name | tr -cd 'a-zA-Z0-9_')
    [ -z "$NAME" ] && err "规则名为空"
    # R108 确定性 bug：原来字符白名单后直接 uci delete —— name 可指向任意 mwan3 段，
    # 接口（wan/wan_2）、策略（balanced 等）、member、globals 一条 API 就能删掉并
    # commit+restart，摧毁 mwan3 主结构（铁律禁改）；wg_/obfs 系统规则的"保护"也
    # 只存在于前端按钮隐藏（protected 标记），直连 API 可绕过。现服务端强制：
    # ① 前缀黑名单与 mwan3_get_ports 的 protected 正则同源；
    # ② 段类型必须是 rule（uci get mwan3.<name> 对命名段返回类型名）
    case "$NAME" in wg_*|wg51821_*|obfs8444_*|obfs8445_*) err "系统规则不可删除" ;; esac
    [ "$(uci -q get mwan3.$NAME)" = "rule" ] || err "规则不存在或不是分流规则"
    # R151 确定性 bug（真 dispatch 沙箱复现）：③ 段必须带端口字段 — default_rule
    # 类型也是 rule 且不带黑名单前缀，①②两道闸全部放行：一次直连 API 即
    # delete+commit+restart 摧毁 0.0.0.0/0 兜底规则（sticky/默认策略全废，落盘
    # 持久化、重启不复活）；事后 params_set/wizard 只会 uci set
    # mwan3.default_rule.*，对已消失的命名段 uci 报 Invalid argument —— 面板
    # 自己修不回来还回 {"ok":true,"saved":true}（假成功叠加）。删除面收敛到与
    # mwan3_get_ports 展示面同一判据（srcp/dstp 全空的规则 UI 本就不列、更不该
    # 可删），default_rule / baidu_to_wanb 等无端口段一并挡下；面板建的规则
    # 必有端口（add_port 强制至少一个），合法删除不受影响
    [ -n "$(uci -q get mwan3.$NAME.src_port)$(uci -q get mwan3.$NAME.dest_port)" ] || err "该规则不带端口字段（default_rule 等核心/ipset 规则仅限 SSH 管理），禁止删除"
    uci -q delete mwan3.${NAME}
    # R180: commit 满盘静默清空守卫（add_port 同轮同修，修前沙箱复现同形态）—
    # del 侧 get 回读反相：目标段应消失；但 destroy 形态整文件清空后 get 一样
    # 为空，_uccommit 的键行数门（staged delete 后 merged 行数 = 提交后应有
    # 行数）是唯一可靠判据。失败恢复真身（规则仍在）+ revert + 诚实 err
    if ! _uccommit mwan3 || [ -n "$(uci -q get mwan3.$NAME 2>/dev/null)" ]; then
        _ucundo mwan3
        err "删除失败：/etc/config/mwan3 提交未落盘（磁盘满或 /etc 只读？）— 已回滚原配置（规则未删除）且未重启 mwan3"
    fi
    rm -f "$_UCSNAP_T" 2>/dev/null
    mwan3 restart >/dev/null 2>&1 &
    out_json
    printf '{"ok":true}'
    ;;

mwan3_status_text)
    TXT=$(mwan3 status 2>&1)
    out_json
    printf '{"text":"%s"}' "$(echo "$TXT" | jesc)"
    ;;

# mwan3 当前 conntrack 按出口 WAN 分布
mwan3_conn_dist)
    out_json
    # SWR：永远秒返缓存，陈旧 > 4s 才后台刷新
    CACHE_F="$CACHE_DIR/mwan3_conn_dist.json"
    P_into _force; FORCE=$_PV   # 0-fork（原 $(P _force) 每次多 1 个子壳）
    _cd_compute() {
        W1=0; W2=0
        W1_IP=$(ifconfig pppoe-wan 2>/dev/null | sed -n 's/.*inet addr:\([0-9.]*\).*/\1/p')
        W2_IP=$(ifconfig pppoe-wan_2 2>/dev/null | sed -n 's/.*inet addr:\([0-9.]*\).*/\1/p')
        if [ -n "$W1_IP" ] || [ -n "$W2_IP" ]; then
            COUNTS=$(awk -v w1="$W1_IP" -v w2="$W2_IP" '
                BEGIN { c1=0; c2=0 }
                w1 != "" && (index($0,"src="w1" ") || index($0,"dst="w1" ")) { c1++; next }
                w2 != "" && (index($0,"src="w2" ") || index($0,"dst="w2" ")) { c2++ }
                END { printf "%d %d", c1, c2 }
            ' "$(_ct_snap_path)" 2>/dev/null)
            set -- $COUNTS
            W1=$1; W2=$2
        fi
        TOTAL=$(cat /proc/sys/net/netfilter/nf_conntrack_count 2>/dev/null || echo 0)
        OTHER=$((TOTAL - W1 - W2))
        [ "$OTHER" -lt 0 ] && OTHER=0
        printf '{"wan1":%d,"wan2":%d,"other":%d,"total":%d,"wan1_ip":"%s","wan2_ip":"%s"}' "$W1" "$W2" "$OTHER" "$TOTAL" "$W1_IP" "$W2_IP"
    }
    if [ -f "$CACHE_F" ] && [ "$FORCE" != "1" ]; then
        AGE=$((_NOW - $(date -r "$CACHE_F" +%s 2>/dev/null || echo 0)))
        cat "$CACHE_F"
        if [ "$AGE" -gt 4 ]; then
            swr_refresh "$CACHE_F" _cd_compute "mwan3_conn_dist"
        fi
        exit 0
    fi
    _cd_compute | swr_sync_pipe "$CACHE_F"
    ;;

# VLAN 模块加 PPPoE 账号修改
vlan_set_pppoe)
    WAN=$(P wan)
    USER_NAME=$(P username)
    PASS=$(P password)
    SAVE=$(P save)
    case "$WAN" in wan|wan_2) ;; *) err "wan 仅支持 wan 或 wan_2" ;; esac
    # 用户名格式：数字字母 + 一些常用符号
    [ -n "$USER_NAME" ] && ! _charset_len "$USER_NAME" 'a-zA-Z0-9._@-' 3 64 && err "用户名格式错"
    # 密码：限长 + 拒 UCI 引号破坏字符（修复 BUG 3）
    [ ${#PASS} -gt 128 ] && err "密码过长"
    # 正向白名单：可见 ASCII（0x20-0x7E）且不含 \ $ ` ' " 换行 — 这些会破坏 /etc/config/network 语法
    if [ -n "$PASS" ]; then
        # R136: 换行必须先单独拦 — tr -d 白名单法有盲区：密码里非白名单字符
        # 若「只有换行」（如 abc%0Adef），tr 删净白名单后仅剩 \n，而
        # $(...) 命令替换剥尾换行使 PASS_FILTERED 回空串 → 检查恒假放行
        # （沙箱 od 复现：leftover 空、ACCEPTED）。\r/\t 等其余控制字符命令
        # 替换不剥、留在 PASS_FILTERED 里照样被下方拦住，唯 \n 独漏。放行的
        # 换行随 uci set network.${WAN}.password 写进 /etc/config/network（全仓
        # 最敏感固件持久区）并 commit，紧接的 ifdown/ifup 用被污染的密码重拨
        # PPPoE：CHAP/PAP secret 里塞进换行 = 认证失败自伤 WAN + 向 pppd secrets
        # sink 注入新行。_has_nl 整串 case 匹配 0 fork，与 username 的
        # _charset_len 换行防线对齐（那条天然拒 \n，本条此前独缺）
        _has_nl "$PASS" && err "密码不可含换行"
        # tr 删掉白名单字符后应剩空串（R104: 删未使用的 PASS_LEN 死代码）
        PASS_FILTERED=$(printf '%s' "$PASS" | LC_ALL=C tr -d 'a-zA-Z0-9!#%&()*+,./:;<=>?@[]^_{|}~ -')
        # PASS_FILTERED 应该为空（所有字符都在白名单里）
        if [ -n "$PASS_FILTERED" ]; then
            err "密码含不允许字符（仅允许英数和常见标点，不可含 \\ \$ \` ' \" 或控制字符）"
        fi
    fi

    # 重要：dry-run 完全不动 UCI（之前会 uci set 进 staging memory → vlan_get 读到假账号）
    # 只有 save=1 才真正写
    if [ "$SAVE" = "1" ]; then
        # R135: 幂等重存门（R130/R134 uci commit 家族第七站）— 前端账号框预填
        # 现值，原样点【💾 保存并重连】是真实路径：同值 uci set 照进 staging，
        # commit 整文件重写 /etc/config/network（全仓最敏感固件持久区，与
        # ports_set_vlan 同文件）。提供的字段逐项与现值比对（未传字段不比 —
        # 既有语义就是不触碰该键；密码空 = 不改，与占位符文案一致），全等即
        # 零 set 零 commit。重连仍无条件执行 — 按钮语义就是「保存并重连」，
        # 用户已确认「断网 5-10 秒」提示，重连本身可能正是操作目的（强制重拨）
        _PPP_CHANGED=0
        [ -n "$USER_NAME" ] && [ "$USER_NAME" != "$(uci -q get network.${WAN}.username)" ] && _PPP_CHANGED=1
        [ -n "$PASS" ] && [ "$PASS" != "$(uci -q get network.${WAN}.password)" ] && _PPP_CHANGED=1
        if [ "$_PPP_CHANGED" = "1" ]; then
            [ -n "$USER_NAME" ] && uci set network.${WAN}.username="$USER_NAME"
            [ -n "$PASS" ] && uci set network.${WAN}.password="$PASS"
            # R180: commit 满盘静默清空守卫（修前真 uci 沙箱复现：满盘下照回
            # 「已保存并重连」，/etc/config/network——全仓最敏感固件持久区——被
            # rename 成 0 字节，紧跟 ifdown/ifup 重拨 + 之后任何 reload/重启都
            # 拿全灭配置起网 = 砖机级后果）。守卫 commit + 本次提供字段逐项 get
            # 回读，失败恢复真身/revert/诚实 err 且不重连（帐密没存上，语义上
            # 「保存」已失败；成功与零变更路径的无条件重连维持 R135 原判不动）
            if ! _uccommit network || \
               { [ -n "$USER_NAME" ] && [ "$(uci -q get network.${WAN}.username 2>/dev/null)" != "$USER_NAME" ]; } || \
               { [ -n "$PASS" ] && [ "$(uci -q get network.${WAN}.password 2>/dev/null)" != "$PASS" ]; }; then
                _ucundo network
                err "保存失败：/etc/config/network 提交未落盘（磁盘满或 /etc 只读？）— 已回滚原配置且未重连，请释放空间后重试"
            fi
            rm -f "$_UCSNAP_T" 2>/dev/null
            LOG="已保存并重连"
        else
            LOG="无变更（与现有配置一致，未重写配置）— 已发起重连"
        fi
        # R104: ifdown + sleep 原在 CGI 前台同步跑（& 只挂 ifup），响应被阻塞
        # 1s+ — 整段后台化（同 wg_restart 修复）；前端 8s 后才刷新，时序充裕
        { ifdown $WAN; sleep 1; ifup $WAN; } >/dev/null 2>&1 &
    else
        # 防御性：如果有遗留 staging（旧版 bug 残留），revert
        uci revert network 2>/dev/null
        # 显示"将要修改"摘要，但不动任何状态
        DESC=""
        [ -n "$USER_NAME" ] && DESC="${DESC:+$DESC, }账号 → $USER_NAME"
        [ -n "$PASS" ] && DESC="${DESC:+$DESC, }密码 → (已隐藏)"
        LOG="试运行通过（${DESC:-无变更}）— 点【保存】才会真正写入"
    fi
    out_json
    printf '{"ok":true,"log":"%s"}' "$(echo "$LOG" | jesc)"
    ;;

*) _SEG_HIT=0 ;;
esac; _SEG_RC=$?; [ "$_SEG_HIT" = 1 ] && exit "$_SEG_RC"
_SEG_HIT=1
case "$ACTION" in

# ============ VLAN ============
vlan_get)
    out_json
    WANS=""
    for w in wan wan_2; do
        IF=$(uci -q get network.$w.ifname)
        USR=$(uci -q get network.$w.username)
        # 安全：uci 值裸插手拼 JSON（同 mwan3_get POL 修复）— SSH 侧写入含 " \
        # 或控制字符的值会破坏整个响应、VLAN 页打不开。ifname 白名单守卫；
        # username 面板写入时已限字符集但 SSH 可绕 → _jesc_inline 正确转义
        case "$IF" in *[!a-zA-Z0-9._-]*) IF='?' ;; esac
        # R220: 记下白名单后的真实 ifname，供下方「物理接口实时状态」表动态并入
        [ "$w" = "wan" ] && _VIF1=$IF || _VIF2=$IF
        USR=$(_jesc_inline "$USR")
        VLAN=${IF##*.}   # 性能：参数扩展替代 echo|awk（每 WAN 省 2 fork），无点时同 awk $NF 返回整串
        STAT=$(wan_status_raw $w)
        # 参数扩展拆 "up|ip|mtu|uptime" — 0 fork
        UP=${STAT%%|*}; TMP=${STAT#*|}; IP=${TMP%%|*}
        [ "$UP" = "1" ] && UPJ=true || UPJ=false
        WANS="${WANS:+$WANS,}{\"name\":\"$w\",\"ifname\":\"$IF\",\"vlan\":\"$VLAN\",\"username\":\"$USR\",\"up\":$UPJ,\"ip\":\"$IP\"}"
    done
    # 性能：单次 awk 扫 /sys/class/net/*/statistics 替代 per-interface 4×cat（原版 6 接口 = 24 forks）
    # 优化：不再 fork "test -d"（原版每接口 fork 一个 shell）— 直接试读 rx_bytes，
    # getline 失败 = 接口不存在。同时每轮重置变量：awk getline 失败时保留旧值，
    # 之前无 /speed 的虚拟接口（VLAN/bridge）会"继承"上一个接口的 speed
    # R220: 候选接口并入当前 UCI 两 WAN 的真实 ifname — 旧列表把 .140/.141 写死，
    # 本模块自己的 vlan_set 改过 VLAN（如 140→100）+ network reload 后，新 VLAN
    # 接口 eth1.4.100 永远不在列表、旧 eth1.4.140 netdev 已不存在被 continue 跳过：
    # 「物理接口实时状态」表恰好丢掉承载 WAN 的那个接口（用户改完 VLAN 最想核对
    # 的就是新接口 up 没 up）。extra 已过上方 [A-Za-z0-9._-] 白名单（坏值成 '?'
    # 在 awk 里跳过，getline 文件路径不做 glob 本就打不开）；静态项保留作回落，
    # extra 尾接 + seen[] 去重保首见序 — WAN ifname 仍在静态列表内（含默认
    # wan=.140/wan_2=.141）时输出逐字节不变
    IFACES=$(awk -v extra="$_VIF1 $_VIF2" '
        BEGIN {
            n = split("eth0 eth1 eth1.4 eth1.4.140 eth1.4.141 br-lan " extra, ifcs, " ")
            first = 1
        }
        END {
            for (i = 1; i <= n; i++) {
                ifc = ifcs[i]
                if (ifc == "?" || seen[ifc]) continue
                seen[ifc] = 1
                base = "/sys/class/net/" ifc
                rx = ""; tx = ""; state = ""; speed = ""
                f = base "/statistics/rx_bytes"
                if ((getline rx < f) <= 0) { close(f); continue }
                close(f)
                f = base "/statistics/tx_bytes"; getline tx < f; close(f)
                f = base "/operstate";           getline state < f; close(f)
                f = base "/speed";               getline speed < f; close(f)
                if (rx == "") rx = 0
                if (tx == "") tx = 0
                if (state == "") state = "unknown"
                if (speed == "" || speed+0 < 0) speed = "-"
                if (!first) printf ","
                first = 0
                printf "{\"name\":\"%s\",\"rx\":%s,\"tx\":%s,\"state\":\"%s\",\"speed\":\"%s\"}", ifc, rx, tx, state, speed
            }
        }
    ' /dev/null 2>/dev/null)
    printf '{"wans":[%s],"ifaces":[%s]}' "$WANS" "$IFACES"
    ;;

vlan_set)
    V1=$(P wan1_vlan)
    V2=$(P wan2_vlan)
    SAVE=$(P save)
    LOG=""
    _VLAN_CHANGED=0
    _V1EXP=""
    _V2EXP=""

    # R142: VLAN ID 范围守卫 1-4094 — 802.1Q VID 是 12-bit 字段，内核
    # vlan_netlink 对 vid ≥ 4095 直接 ERANGE 拒建（4095 保留、0 是优先级
    # 标签帧）。越界值（如 14001 — 裸文本输入框多敲一位）_is_num 放行后
    # uci commit 照写，network reload 时底层 VLAN 设备建不出来 →
    # pppoe-wan 永远拨不上（主线断网），面板却回「已保存」。
    # R143: 两字段校验全部前置到任何 uci 写之前（旧结构两处沙箱实证）：
    #  (1) 非数字输入（裸文本框敲 abc/2o0）`[ -n ] && _is_num` 失败后整块
    #      静默跳过，save=1 仍空跑 network reload 并回 ok:true
    #      「network reload 已发起」（前端 toast ✓ 已执行）— 假成功；
    #  (2) 旧 WAN2 守卫位于 WAN1 uci commit **之后**：V1 合法有变更 +
    #      V2 非法时 WAN1 已提交才拒绝，"未写入任何改动"是谎报，且 err
    #      早退跳过 reload — 已提交未生效的 ifname 潜伏到下次 reload/
    #      重启才突然生效（uci.db diff 实证）。现在 err 全在写之前 =
    #      拒绝路径真零写。空字段仍静默跳过（表单只填一格是合法用法）；
    #      前导零形态（09）维持 R121 原判不动
    if [ -n "$V1" ]; then
        _is_num "$V1" || err "WAN1 VLAN 须为 1-4094 的纯数字（收到 $V1）— 未写入任何改动"
        { [ "$V1" -ge 1 ] && [ "$V1" -le 4094 ]; } || err "WAN1 VLAN 须在 1-4094 之间（收到 $V1）— 未写入任何改动"
    fi
    if [ -n "$V2" ]; then
        _is_num "$V2" || err "WAN2 VLAN 须为 1-4094 的纯数字（收到 $V2）— 未写入任何改动"
        { [ "$V2" -ge 1 ] && [ "$V2" -le 4094 ]; } || err "WAN2 VLAN 须在 1-4094 之间（收到 $V2）— 未写入任何改动"
    fi

    if [ -n "$V1" ]; then
        OLD_IF=$(uci -q get network.wan.ifname)
        # 性能：参数扩展取 $1.$2（原 echo|awk 2 fork）；无点时 BASE 留空（同 awk NF>=2 守卫）
        BASE=""
        case "$OLD_IF" in *.*) _rest=${OLD_IF#*.}; BASE="${OLD_IF%%.*}.${_rest%%.*}" ;; esac
        NEW_IF="$BASE.$V1"
        if [ -n "$BASE" ] && [ "$OLD_IF" != "$NEW_IF" ]; then
            if [ "$SAVE" = "1" ]; then
                # R180: 撤掉此处（与 WAN2 块）的各自裸 commit — 两 WAN 改动合并
                # 到下方单次守卫 commit（见 reload 块），少一次 /etc/config/network
                # 整文件闪存重写，且拒绝路径全有或全无（旧结构 V1 提交成功后
                # V2 才失败时半套变更落盘的残余窗口一并关死，R143 精神收尾）
                uci set network.wan.ifname="$NEW_IF"
                _V1EXP="$NEW_IF"
                _VLAN_CHANGED=1
                LOG="${LOG}[已保存] WAN1: $OLD_IF -> $NEW_IF\n"
            else
                # R108: dry-run 早已零写入（uci set 只在 save=1 分支），"重启失效"
                # 是旧行为残留文案 —— 什么都没生效，何来失效。改为如实说"未写入"
                LOG="${LOG}[试运行] WAN1 将改为 $NEW_IF（未写入）\n"
            fi
        fi
    fi

    if [ -n "$V2" ]; then
        OLD_IF=$(uci -q get network.wan_2.ifname)
        BASE=""
        case "$OLD_IF" in *.*) _rest=${OLD_IF#*.}; BASE="${OLD_IF%%.*}.${_rest%%.*}" ;; esac
        NEW_IF="$BASE.$V2"
        if [ -n "$BASE" ] && [ "$OLD_IF" != "$NEW_IF" ]; then
            if [ "$SAVE" = "1" ]; then
                uci set network.wan_2.ifname="$NEW_IF"
                _V2EXP="$NEW_IF"
                _VLAN_CHANGED=1
                LOG="${LOG}[已保存] WAN2: $OLD_IF -> $NEW_IF\n"
            else
                # R104: 补 WAN2 试运行日志（WAN1 分支一直有，这里漏了 —
                # 只改 WAN2 的 dry-run 此前完全无回显，像没生效）
                LOG="${LOG}[试运行] WAN2 将改为 $NEW_IF（未写入）\n"
            fi
        fi
    fi

    # R104: reload 提示按实际行为区分 — 原来试运行也显示"network reload 已发起"
    # （误导：dry-run 根本没触发 reload）；顺带去掉 dry-run 时空跑的后台 fork
    # R175: 零变更无条件 restart 收口（R130/R134/R135 uci commit 家族末位漏网）—
    # VLAN 页两输入框预填当前 VLAN，用户原样点【💾 保存到配置】(或重复点确认)时
    # 两 WAN 的 OLD_IF==NEW_IF，上方零 uci set 零 commit（写侧本就幂等），但这里
    # network reload 曾无条件触发 = 整机 network 栈重载 + 双 PPPoE 重拨（confirm
    # 已吓唬「断网 5-10 秒」），配置一字未改却真断网（沙箱 mock uci + network init
    # 复现：零 commit 却记录 [network reload]）。仅在确有 ifname 变更时 reload；
    # 零变更如实告知未 reload。vlan_set_pppoe 的 reconnect 是「保存并重连」显式
    # 语义的例外，本端点不在其列 — BASE 空 / 值全等等所有零写路径一并免 reload
    if [ "$SAVE" = "1" ]; then
        if [ "$_VLAN_CHANGED" = "1" ]; then
            # R180: commit 满盘静默清空守卫（修前真 uci 沙箱复现：满盘下照回
            # 「[已保存]…network reload 已发起」，/etc/config/network 被 rename
            # 成 0 字节且紧跟 reload 拿全灭配置起网 — lan/switch/双 PPPoE 全没，
            # 砖机级后果）。单次守卫 commit + 逐 WAN get 回读目标 ifname，失败
            # 恢复真身/revert/诚实 err — 拒绝路径真零写、不 reload
            _UCVOK=1
            _uccommit network || _UCVOK=0
            [ -n "$_V1EXP" ] && [ "$(uci -q get network.wan.ifname 2>/dev/null)" != "$_V1EXP" ] && _UCVOK=0
            [ -n "$_V2EXP" ] && [ "$(uci -q get network.wan_2.ifname 2>/dev/null)" != "$_V2EXP" ] && _UCVOK=0
            if [ "$_UCVOK" != "1" ]; then
                _ucundo network
                err "保存失败：/etc/config/network 提交未落盘（磁盘满或 /etc 只读？）— 已回滚原配置、未写入任何改动、未 reload"
            fi
            rm -f "$_UCSNAP_T" 2>/dev/null
            /etc/init.d/network reload >/dev/null 2>&1 &
            LOG="${LOG}network reload 已发起"
        else
            LOG="${LOG}无变更（VLAN 与当前配置一致，未写入、未 reload）"
        fi
    else
        LOG="${LOG}试运行结束 — 点【保存】才会写入并 reload"
    fi

    out_json
    # R112: LOG 里的 \n 是双引号内的字面反斜杠+n（shell 不解释）——BusyBox 默认
    # echo 不带 -e 原样透传，jesc 再把反斜杠双写成 \\n，前端 <pre> 显示字面 "\n"
    # 而非换行（多段日志挤成一行）。printf %b（POSIX，ash 内建零 fork）把 \n
    # 还原成真换行，jesc 的 NR>1 多行路径本就正确输出 JSON \n
    printf '{"ok":true,"log":"%s"}' "$(printf '%b' "$LOG" | jesc)"
    ;;

*) _SEG_HIT=0 ;;
esac; _SEG_RC=$?; [ "$_SEG_HIT" = 1 ] && exit "$_SEG_RC"
_SEG_HIT=1
case "$ACTION" in

# ============ WireGuard ============
wg_get)
    out_json
    WG_DIR="/data/other/wg"
    CONF="/data/other/wg/wg0.conf"
    # 性能：3 条 grep|awk|head 链（共 ~12 进程）→ 1 个 awk 读一遍 conf。
    # 空值用 "-" 占位保证 set -- 分词位置稳定。
    set -- $(awk '
        BEGIN { l = "-"; a = "-"; p = "-" }
        # R105: 去行尾 \r — CRLF 手编 wg0.conf 时 $NF 尾带 \r，裸 \r 进
        # listen_port/address JSON 字符串会让前端 JSON.parse 抛错，整个 WG 模块打不开
        { sub(/\r$/, ""); low = tolower($0) }
        low ~ /listenport/  && l == "-" { l = $NF }
        low ~ /^address/    && a == "-" { a = $NF }
        low ~ /privatekey/  && p == "-" { p = $NF }
        END { print l, a, p }
    ' "$CONF" 2>/dev/null || echo "- - -")
    LISTEN=$1; ADDR=$2; PRIV=$3
    [ "$LISTEN" = "-" ] && LISTEN=""
    [ "$ADDR" = "-" ] && ADDR=""
    [ "$PRIV" = "-" ] && PRIV=""
    # R116: mwan3_get 的 POL 守卫同款 — 手编 wg0.conf 值带引号/反斜杠时裸插 JSON
    # 让整个 WG 模块打不开（R105 修过同处的 CRLF，引号/反斜杠一直漏；沙箱
    # Address = "10.10.0.1/24" 复现 JSON.parse 报错）。ListenPort 必须纯数字；
    # Address 白名单 IPv4/IPv6/CIDR 字符集，非法即清空走下方 ip addr 运行时兜底
    # （展示真实接口地址，比原样透出坏值有用）。0 fork case 校验。
    case "$LISTEN" in *[!0-9]*) LISTEN="" ;; esac
    case "$ADDR" in *[!0-9a-fA-F:./,]*) ADDR="" ;; esac
    [ -n "$ADDR" ] || ADDR=$(ip -4 addr show dev wg0 2>/dev/null | awk '/inet /{print $2; exit}')
    pgrep -f wireguard-go >/dev/null && RUN=true || RUN=false
    MTU=$(cat /sys/class/net/wg0/mtu 2>/dev/null || echo 0)
    QLEN=$(cat /sys/class/net/wg0/tx_queue_len 2>/dev/null || echo 0)

    # WAN1 直接承载原生 WireGuard；WAN2 的 8444 混淆服务运行在内网 Mac 上。
    # 路由器只能检查 WAN2 服务是否可达及端口转发是否仍存在。
    WAN1_POLICY=$(uci -q get mwan3.wg_dport_to_wan.use_policy 2>/dev/null)
    [ "$WAN1_POLICY" = "wan_only" ] && WAN1_PINNED=true || WAN1_PINNED=false
    # 性能：探测混淆服务的 wget 在目标不可达时每次阻塞满 2s → 结果缓存 30s
    # （状态展示场景 30s 陈旧可接受；宕机时也不再每次轮询都撞 2s 超时）
    WAN2_FW_PORT=$(uci -q get firewall.wan8444rdr1.src_dport 2>/dev/null)
    WAN2_FW_TARGET=$(uci -q get firewall.wan8444rdr1.dest_ip 2>/dev/null)
    _wg_probe_wan2() {
        [ -n "$WAN2_FW_TARGET" ] && [ -n "$WAN2_FW_PORT" ] || { echo false; return; }
        if wget -S -O /dev/null -T 2 "http://${WAN2_FW_TARGET}:${WAN2_FW_PORT}/" 2>&1 | grep -q 'HTTP/1.1 400 Bad Request'; then
            echo true
        else
            echo false
        fi
    }
    WAN2_OBFS_RUN=$(cached wg_wan2_probe 30 _wg_probe_wan2)
    [ "$WAN2_OBFS_RUN" = "true" ] || WAN2_OBFS_RUN=false
    [ -n "$WAN2_FW_PORT" ] && [ -n "$WAN2_FW_TARGET" ] && WAN2_OBFS_FW=true || WAN2_OBFS_FW=false

    PUB=""
    [ -n "$PRIV" ] && [ -x /data/other/wg/wg ] && PUB=$(echo "$PRIV" | /data/other/wg/wg pubkey 2>/dev/null)

    # Peers from `wg show dump` —— 用 PID 临时文件，避免冷打开/并发刷新互相截断。
    # 性能重写：原来 shell 循环每 peer 1 个 $(awk)（субshell+awk = 2 进程），
    # 外加 tail + sed + 双临时文件 ≈ 10 peer 24 进程；现在单 awk 一遍算完
    # active/stale/keepalive 统计 + 人类可读字节 + peers JSON（2 进程，与 peer 数无关）。
    # 安全：wg dump 字段是机器生成（base64 / ip:port / CIDR，无引号反斜杠），无需 jesc —
    # 与原实现口径一致。peers JSON 无空格（dump 字段本身无空格），set -- 分词安全。
    PEERS=""
    PEER_COUNT=0
    ACTIVE_COUNT=0
    STALE_COUNT=0
    KEEPALIVE_MISSING=0
    if [ -x "$WG_DIR/wg" ]; then
        WG_DUMP="/tmp/.wg_dump.$$"
        trap "rm -f $WG_DUMP" EXIT
        if command -v timeout >/dev/null 2>&1; then
            timeout 3 "$WG_DIR/wg" show wg0 dump > "$WG_DUMP" 2>/dev/null || true
        else
            "$WG_DIR/wg" show wg0 dump > "$WG_DUMP" 2>/dev/null || true
        fi
        set -- $(awk -F'\t' -v now="$_NOW" '
            function hb(n,   u) {
                u = "B"
                if (n > 1024) { n /= 1024; u = "K" }
                if (n > 1024) { n /= 1024; u = "M" }
                if (n > 1024) { n /= 1024; u = "G" }
                return sprintf("%.1f%s", n, u)
            }
            NR == 1 { next }          # 首行是 interface 自身
            $1 == "" { next }
            {
                pc++
                ka = $8
                if (ka == "off" || ka == "") { km++; ka = "off" }
                age = 0; act = "false"; stale = "false"
                if ($5 ~ /^[0-9]+$/ && $5 + 0 > 0) {
                    age = now - $5
                    if (age <= 180) { act = "true"; ac++ }
                    else if (age > 86400) { stale = "true"; sc++ }
                }
                peers = peers sprintf(",{\"pubkey\":\"%s\",\"endpoint\":\"%s\",\"allowed_ips\":\"%s\",\"last_handshake\":\"%s\",\"handshake_age\":%d,\"active\":%s,\"stale\":%s,\"keepalive\":\"%s\",\"tx_human\":\"%s\",\"rx_human\":\"%s\"}", \
                    $1, $3, $4, $5, age, act, stale, ka, hb($7 + 0), hb($6 + 0))
            }
            END { printf "%d %d %d %d %s", pc+0, ac+0, sc+0, km+0, substr(peers, 2) }
        ' "$WG_DUMP" 2>/dev/null)
        PEER_COUNT=${1:-0}; ACTIVE_COUNT=${2:-0}; STALE_COUNT=${3:-0}; KEEPALIVE_MISSING=${4:-0}; PEERS=${5:-}
        rm -f "$WG_DUMP"
        trap - EXIT
    fi

    WG_EP1=$(uci -q get wan2admin.wg.endpoint 2>/dev/null)
    [ -z "$WG_EP1" ] && WG_EP1="your-domain.example.com"
    WG_EP2=$(uci -q get wan2admin.wg.backup_endpoint 2>/dev/null)
    [ -z "$WG_EP2" ] && WG_EP2="backup.example.com"
    printf '{"ok":true,"listen_port":"%s","public_key":"%s","address":"%s","running":%s,"mtu":%d,"tx_queue_len":%d,"primary":{"endpoint":"%s","port":51820,"transport":"WireGuard / UDP","mwan_pinned":%s},"backup":{"endpoint":"%s","port":8444,"transport":"wstunnel / TCP","target":"127.0.0.1:51821","running":%s,"forwarding":%s},"peer_count":%d,"active_count":%d,"stale_count":%d,"keepalive_missing":%d,"peers":[%s]}' \
        "${LISTEN:-}" "$PUB" "${ADDR:-}" "$RUN" "${MTU:-0}" "${QLEN:-0}" "$(_jesc_inline "$WG_EP1")" "$WAN1_PINNED" "$(_jesc_inline "$WG_EP2")" "$WAN2_OBFS_RUN" "$WAN2_OBFS_FW" "$PEER_COUNT" "$ACTIVE_COUNT" "$STALE_COUNT" "$KEEPALIVE_MISSING" "$PEERS"
    ;;

wg_view_conf)
    # 安全：默认隐藏 PrivateKey（admin 已在创建时见过；不必每次都明文返回）
    # XSS 把 conf 拉到外网就会泄露服务端身份
    # 显式传 reveal=YES_SHOW_PRIVKEY 才返回完整内容
    out_json
    REVEAL=$(P reveal)
    if [ "$REVEAL" = "YES_SHOW_PRIVKEY" ]; then
        C=$(cat /data/other/wg/wg0.conf 2>/dev/null | jesc)
    else
        # R149: 原 sed 只认列首大小写精确的 "PrivateKey" — 而 wg setconf/syncconf
        # 的官方解析器（wireguard-tools config.c）先剥掉行内全部空白再 strncasecmp
        # 大小写不敏感比键名，本文件 wg_get/add_peer 读取也早用 tolower 对齐了该
        # 语义。于是 "  privatekey = X"（缩进/小写等手编异形）隧道完全正常、
        # wg_get 正常展示，唯独本"脱敏"视图原样透出服务端私钥 — 恰好击穿
        # R73 为 XSS 外泄设的这道防线（沙箱复现）。改为按解析器同款语义判定：
        # 剥全部空白 + tolower 后以 privatekey= 开头的行才是活的私钥行，
        # 一律截掉首个 = 之后内容。面板自写的规范 conf 输出与原 sed 逐字节等价
        # R150: PresharedKey 同为 wg(8) 定义的秘密材料（额外对称加密层/抗量子层，
        # 泄露即废），add_peer(psk=1)/toggle_psk 都会往 [Peer] 块写
        # "PresharedKey = xxx" — 而本视图 R73 起只遮 PrivateKey，"redacted":true
        # 的响应把全部 peer 的 PSK 原样发给浏览器（真 dispatch 复现：规范/手编
        # 异形两形态双穿透）。XSS 拉"脱敏版"照样收齐 PSK；用户把"安全版"贴进
        # 工单/群聊同样泄密。按同一解析器语义补遮；无 PSK 的 conf 输出逐字节不变
        C=$(awk '{
                t = $0; gsub(/[[:space:]]/, "", t); t = tolower(t)
                if (t ~ /^privatekey=/ || t ~ /^presharedkey=/) sub(/=.*/, "= [REDACTED — 传 reveal=YES_SHOW_PRIVKEY 查看]")
                print
            }' /data/other/wg/wg0.conf 2>/dev/null | jesc)
    fi
    printf '{"conf":"%s","redacted":%s}' "$C" "$([ "$REVEAL" = "YES_SHOW_PRIVKEY" ] && echo false || echo true)"
    ;;

wg_view_status)
    out_json
    S=$(/data/other/wg/wg show 2>&1 | jesc)
    printf '{"status":"%s"}' "$S"
    ;;

wg_restart)
    # 性能：原来 down.sh + sleep 1 在 CGI 前台同步跑（& 只挂在 up.sh 上），
    # 响应被白白阻塞 1s+ 且占住一个 uhttpd worker（-n 10）。整段后台化，
    # 组内统一重定向 /dev/null 防止子进程握着 CGI stdout 管道拖住 uhttpd。
    { [ -x /data/other/wg/down.sh ] && /data/other/wg/down.sh; sleep 1
      [ -x /data/other/wg/up.sh ] && /data/other/wg/up.sh; } >/dev/null 2>&1 &
    out_json
    printf '{"ok":true}'
    ;;

wg_optimize)
    out_json
    WG_DIR=/data/other/wg
    CONF="$WG_DIR/wg0.conf"
    UP="$WG_DIR/up.sh"
    MTU=1280
    [ ! -d "$WG_DIR" ] && err "WireGuard 目录不存在"
    [ ! -f "$CONF" ] && err "wg0.conf 不存在"
    [ ! -x "$WG_DIR/wg" ] && err "wg 工具不存在"

    wg_lock
    TS=$(date +%Y%m%d-%H%M%S)
    cp "$CONF" "$CONF.bak-$TS" 2>/dev/null || true
    [ -f "$UP" ] && cp "$UP" "$UP.bak-$TS" 2>/dev/null || true

    # R128: tmp 与目标同目录 — /tmp→/data 跨文件系统 mv 走 unlink+O_TRUNC 拷贝
    # （strace 实证先删旧文件再写新），断电/SIGKILL 击中窗口 wg0.conf（含服务端
    # 私钥）直接残缺或消失；同目录 rename 内核原子，最坏留旧内容
    TMP_CONF="$WG_DIR/.wg0.conf.opt.$$"
    awk '
        function flush_peer() {
            if (in_peer && saw_pub && !has_keepalive) print "PersistentKeepalive = 25"
        }
        /^\[Peer\]/ {
            flush_peer()
            in_peer=1; saw_pub=0; has_keepalive=0
            print
            next
        }
        /^\[Interface\]/ {
            flush_peer()
            in_peer=0; saw_pub=0; has_keepalive=0
            print
            next
        }
        in_peer && /^PublicKey[[:space:]]*=/ { saw_pub=1; print; next }
        in_peer && /^PersistentKeepalive[[:space:]]*=/ {
            if (!has_keepalive) print "PersistentKeepalive = 25"
            has_keepalive=1
            next
        }
        { print }
        END { flush_peer(); print "#WAN2ADMIN_TMP_EOF" }
    ' "$CONF" > "$TMP_CONF" && tmp_ok "$TMP_CONF" && mv "$TMP_CONF" "$CONF" || rm -f "$TMP_CONF"
    # R163: tmp_ok — ENOSPC 下 awk exit 0 写出空/半截 tmp，mv 会把含服务端私钥
    # 的 wg0.conf 换成空壳（.bak-TS 同轮 cp 在满盘下也建不出来）；验完整才 mv，
    # 失败保持既有静默继续语义（keepalive 补写非本端点主职，conf 原样未动）

    # R129: 内嵌 up.sh 与 system/optimize/wg-up.sh（路由器真身镜像）须逐字节全等 —
    # 原删减版一键优化就把真身降级（丢发夹 NAT/renice/RPS=0 显式写/缓冲 sysctl/
    # fq_codel quantum/boot-history 封顶），且随开机与防火墙 reload 反复生效；
    # deploy 增 WGUPEOF≡wg-up.sh cmp 闸防再跑偏。写入走同目录 tmp+mv 原子换：
    # up.sh 是防火墙 include/开机关键路径，cat > 是 O_TRUNC 就地截断，写途中
    # 断电/SIGKILL/ENOSPC 留半条 iptables 的残缺脚本（沙箱 fifo+kill 实证）；
    # chmod 在 mv 前 — 换名落地瞬间即可执行，无 644 窗口
    TMP_UP="$WG_DIR/.up.sh.opt.$$"
    cat > "$TMP_UP" <<'WGUPEOF' && chmod +x "$TMP_UP" && mv "$TMP_UP" "$UP" || rm -f "$TMP_UP"
#!/bin/sh
WG=/data/other/wg
IF=wg0
CONF="$WG/wg0.conf"
ADDR=10.10.0.1/24
# 1280 是鲁棒值: PPPoE 重拨后路径 MTU 会变, 1412 曾在 2026-08-13 下午重拨后大包黑洞
MTU=1280
LOG=/tmp/wg-up.log

# 防止 hotplug / fw 重载 / 面板同时跑两份（拿不到锁的直接退出）
exec 7>>/tmp/wg-up.lock
flock -n 7 || exit 0

log() { echo "[$(date '+%F %T')] $*" >> "$LOG" 2>/dev/null; }

[ -x "$WG/wireguard-go" ] || { log "wireguard-go missing"; exit 1; }
[ -x "$WG/wg" ] || { log "wg missing"; exit 1; }
[ -f "$CONF" ] || { log "wg0.conf missing"; exit 1; }

if [ ! -d "/sys/class/net/$IF" ]; then
    # 8>&- 防继承面板 wg_lock 的 fd（否则常驻 daemon 把 flock 永久占住）；
    # 7 是本脚本的 wg-up.lock，其余为 fw3/procd 可能传下来的锁句柄，一并关掉。
    # GOGC/GOMEMLIMIT 压低 Go 堆，路由器内存只有 884 MB。
    GOGC=60 GOMEMLIMIT=64MiB "$WG/wireguard-go" "$IF" </dev/null >> "$LOG" 2>&1 \
        3>&- 4>&- 5>&- 6>&- 7>&- 8>&- 9>&- 1000>&- &
    sleep 1
fi

ip link show "$IF" >/dev/null 2>&1 || { log "$IF not found"; exit 1; }
ip addr show dev "$IF" 2>/dev/null | grep -q "10.10.0.1/24" || ip addr add "$ADDR" dev "$IF" 2>/dev/null || true

if "$WG/wg" show "$IF" >/dev/null 2>&1; then
    "$WG/wg" syncconf "$IF" "$CONF" 2>/dev/null || "$WG/wg" setconf "$IF" "$CONF" 2>/dev/null || true
else
    "$WG/wg" setconf "$IF" "$CONF" 2>/dev/null || true
fi

ip link set "$IF" mtu "$MTU" 2>/dev/null || true
ip link set "$IF" txqueuelen 1000 2>/dev/null || true
tc qdisc replace dev "$IF" root fq_codel quantum "$MTU" 2>/dev/null || true
ip link set "$IF" up 2>/dev/null || true

sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1 || true
for f in /proc/sys/net/ipv4/conf/all/rp_filter /proc/sys/net/ipv4/conf/default/rp_filter /proc/sys/net/ipv4/conf/wg0/rp_filter; do
    [ -f "$f" ] && echo 0 > "$f" 2>/dev/null || true
done

# WG 客户端经域名访问对外服务的发夹(hairpin):
# wg0 来的、目标为当前 WAN IP 的流量并入 zone_wan_prerouting(全部端口转发自动生效),
# 回程走默认网关无需 SNAT。按 WAN IP 限定, 不影响直连 LAN IP 的流量。
# 性能: /prefix 剥离并进 awk(原 awk|cut, 每次 fw 重载省 2 fork; dual-ddns iface_ip 同款)
# PPPoE 重拨换 IP 后，旧公网 IP 的发夹规则先摘掉，再补当前两条
W1=$(ip -4 addr show pppoe-wan 2>/dev/null | awk '/inet /{sub(/\/.*/, "", $2); print $2; exit}')
W2=$(ip -4 addr show pppoe-wan_2 2>/dev/null | awk '/inet /{sub(/\/.*/, "", $2); print $2; exit}')
iptables -t nat -S PREROUTING 2>/dev/null | awk -v w1="$W1" -v w2="$W2" '
    /-i wg0 / && /-j zone_wan_prerouting/ {
        ip=""
        for (i=1; i<=NF; i++) if ($i == "-d") { ip=$(i+1); sub(/\/32$/, "", ip) }
        if (ip != "" && ip != w1 && ip != w2) print ip
    }
' | while read -r old_wip; do
    [ -n "$old_wip" ] && iptables -t nat -D PREROUTING -i "$IF" -d "$old_wip" -j zone_wan_prerouting 2>/dev/null || true
done
for WIP in $W1 $W2; do
    [ -n "$WIP" ] || continue
    iptables -t nat -C PREROUTING -i "$IF" -d "$WIP" -j zone_wan_prerouting 2>/dev/null || \
      iptables -t nat -I PREROUTING 1 -i "$IF" -d "$WIP" -j zone_wan_prerouting 2>/dev/null || true
done

iptables -C FORWARD -i "$IF" -j ACCEPT 2>/dev/null || iptables -I FORWARD 1 -i "$IF" -j ACCEPT
iptables -C FORWARD -o "$IF" -j ACCEPT 2>/dev/null || iptables -I FORWARD 1 -o "$IF" -j ACCEPT
# 手机 full 隧道的 QUIC（UDP/443）没有进代理：假 IP 198.18 和国外真实 IP 都会从 WAN 丢出去。
# 拒绝后客户端改走 TCP，TCP 在 PREROUTING 已被转到 ShellCrash。国内地址（cn_ip）不动。
iptables -C FORWARD -d 198.18.0.0/15 -p udp --dport 443 -j REJECT --reject-with icmp-port-unreachable 2>/dev/null || \
  iptables -I FORWARD 1 -d 198.18.0.0/15 -p udp --dport 443 -j REJECT --reject-with icmp-port-unreachable 2>/dev/null || true
iptables -C FORWARD -i "$IF" -p udp --dport 443 -m set ! --match-set cn_ip dst -j REJECT --reject-with icmp-port-unreachable 2>/dev/null || \
  iptables -I FORWARD 1 -i "$IF" -p udp --dport 443 -m set ! --match-set cn_ip dst -j REJECT --reject-with icmp-port-unreachable 2>/dev/null || true
iptables -C INPUT -p udp --dport 51820 -j ACCEPT 2>/dev/null || iptables -I INPUT 1 -p udp --dport 51820 -j ACCEPT
iptables -t mangle -C FORWARD -i "$IF" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null || \
  iptables -t mangle -I FORWARD 1 -i "$IF" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null || true
iptables -t mangle -C FORWARD -o "$IF" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null || \
  iptables -t mangle -I FORWARD 1 -o "$IF" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null || true
# 51820 主隧道、51821 备用隧道；FORWARD 覆盖经路由器转发的 WG 包
for WPORT in 51820 51821; do
    iptables -t mangle -C OUTPUT -p udp --sport "$WPORT" -j DSCP --set-dscp-class AF41 2>/dev/null || \
      iptables -t mangle -I OUTPUT 1 -p udp --sport "$WPORT" -j DSCP --set-dscp-class AF41 2>/dev/null || true
    iptables -t mangle -C FORWARD -p udp --sport "$WPORT" -j DSCP --set-dscp-class AF41 2>/dev/null || \
      iptables -t mangle -I FORWARD 1 -p udp --sport "$WPORT" -j DSCP --set-dscp-class AF41 2>/dev/null || true
    iptables -t mangle -C PREROUTING -p udp --dport "$WPORT" -j DSCP --set-dscp-class AF41 2>/dev/null || \
      iptables -t mangle -I PREROUTING 1 -p udp --dport "$WPORT" -j DSCP --set-dscp-class AF41 2>/dev/null || true
done
iptables -t nat -C PREROUTING -p tcp --dport 51123 -j REDIRECT --to-port 80 2>/dev/null || \
  iptables -t nat -I PREROUTING -p tcp --dport 51123 -j REDIRECT --to-port 80 2>/dev/null || true

# --- WG 性能调优 (2026-08-13): 进程优先级 + 多核分流 + 缓冲上限 ---
# 注: performance governor 已于 2026-08-13 14:49 回滚(当日两次原因不明重启, 预防性排除)
# 开机历史记录(每次启动只记一行, /tmp 标记文件重启即失)
if [ ! -f /tmp/.boot-logged ]; then
    date -d @$(($(date +%s) - $(awk '{print int($1)}' /proc/uptime))) '+%F %T' >> /data/usr/optimize/boot-history.log 2>/dev/null || date >> /data/usr/optimize/boot-history.log
    touch /tmp/.boot-logged
    # 封顶(2026-08-14 闪存磨损审计原则: 日志不无界写闪存): 超 400 行截到 200,
    # 只在开机路径查一次, 稳态多年才触发一回, 追加的写放大可忽略
    BHL=/data/usr/optimize/boot-history.log
    if [ -f "$BHL" ] && [ "$(wc -l < "$BHL" 2>/dev/null || echo 0)" -gt 400 ] 2>/dev/null; then
        tail -200 "$BHL" > "${BHL}.tmp.$$" 2>/dev/null && mv "${BHL}.tmp.$$" "$BHL" 2>/dev/null || rm -f "${BHL}.tmp.$$"
    fi
fi
# wireguard-go 提优先级, 避免被 mihomo / docker 抢 CPU (绝对值, 幂等)
WGPID=$(pgrep -f "$WG/wireguard-go" | head -n1)
[ -n "$WGPID" ] && renice -10 -p "$WGPID" 2>/dev/null
# RPS 已于 2026-08-13 15:05 回滚(当日三次原因不明重启, 排除所有内核层改动)
echo 0 > "/sys/class/net/$IF/queues/rx-0/rps_cpus" 2>/dev/null || true
# 缓冲上限: wireguard-go 申请大 UDP socket buffer 时不再被 208KB 掐死(重启进程后生效)
sysctl -w net.core.netdev_max_backlog=2500 >/dev/null 2>&1 || true
sysctl -w net.core.rmem_max=8388608 >/dev/null 2>&1 || true
sysctl -w net.core.wmem_max=8388608 >/dev/null 2>&1 || true

# 重拨换 IP 后清掉指向旧公网 IP 的 51820/51821 conntrack 残留（7>&- 不把本脚本的锁传下去）
[ -x /data/usr/optimize/wg-conntrack-heal.sh ] && /data/usr/optimize/wg-conntrack-heal.sh 7>&- || true
log "optimized up: mtu=$MTU qlen=$(cat /sys/class/net/$IF/tx_queue_len 2>/dev/null) gov=$(cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor 2>/dev/null) wgnice=$(awk '{print $19}' /proc/$WGPID/stat 2>/dev/null)"
WGUPEOF

    # R128: 8>&- 切断 wg_lock fd 向 up.sh 子树的继承 — wg0 恰好没起时 up.sh 会
    # 直接后台拉起 wireguard-go 常驻进程，daemon 抱着继承的 fd 8 把
    # /tmp/wan2admin_wg0.lock 永久 LOCK_EX（CGI 退出也不放）→ 此后所有 WG 写
    # 端点 flock -w 5 全部超时"正被其他操作修改"直到隧道重启（沙箱两级链复现；
    # busybox ash 对外部命令 exec 时 CLOEXEC 剥掉 savefd，实测 daemon 零锁 fd）
    "$UP" >/dev/null 2>&1 8>&- || true
    "$WG_DIR/wg" syncconf wg0 "$CONF" 2>/dev/null || true

    CUR_MTU=$(cat /sys/class/net/wg0/mtu 2>/dev/null || echo 0)
    CUR_QLEN=$(cat /sys/class/net/wg0/tx_queue_len 2>/dev/null || echo 0)
    MISSING=$(awk '
        function flush(){ if(in_peer && saw_pub && !has) n++ }
        /^\[Peer\]/{ flush(); in_peer=1; saw_pub=0; has=0; next }
        /^\[Interface\]/{ flush(); in_peer=0; next }
        in_peer && /^PublicKey[[:space:]]*=/ { saw_pub=1; next }
        in_peer && /^PersistentKeepalive[[:space:]]*=/ { has=1; next }
        END{ flush(); print n+0 }
    ' "$CONF")
    printf '{"ok":true,"mtu":%d,"tx_queue_len":%d,"keepalive_missing":%d,"backup":"%s"}' \
        "${CUR_MTU:-0}" "${CUR_QLEN:-0}" "${MISSING:-0}" "$TS"
    ;;

wg_add_peer)
    NAME=$(P name)
    IP=$(P ip)
    MODE=$(P mode)         # split (默认) / full
    USE_PSK=$(P psk)       # 1 = 启用 PSK
    [ -z "$NAME" ] || [ -z "$IP" ] && err "name 和 ip 都要填"
    _charset_len "$NAME" 'a-zA-Z0-9_-' 1 32 || err "name 只允许字母数字-_（≤32 字符）"
    # 安全+性能：_is_ip4 内建校验替代 echo|grep（省 2 fork）。旧正则放行 999 段 /
    # 前导零（inet_pton 拒收 → conf 中毒 syncconf 永久失败）和 /99 前缀（同拒收）
    _is_ip4 "${IP%%/*}" || err "IP 格式错（段 0-255、禁前导零，如 10.10.0.5/32）"
    case "$IP" in
        */*) case "${IP#*/}" in
                0|[1-9]|[12][0-9]|3[0-2]) ;;
                *) err "CIDR 前缀需 0-32（如 10.10.0.5/32）" ;;
             esac ;;
    esac
    [ ! -x /data/other/wg/wg ] && err "wg 工具不存在"
    case "$MODE" in split|full|"") ;; *) err "mode 仅 split / full" ;; esac
    [ -z "$MODE" ] && MODE=split

    # 🔒 并发：另外的 wg_add/del/import/toggle_psk 同时跑会撕裂 wg0.conf
    wg_lock

    # R108: 重复 AllowedIP 会让后写 peer 静默抢走先前 peer 的路由（无报错断连）
    _wg_ip_taken "${IP%%/*}" && err "IP ${IP%%/*} 已被现有 peer 或服务端占用"

    PRIV=$(/data/other/wg/wg genkey 2>/dev/null)
    PUB=$(echo "$PRIV" | /data/other/wg/wg pubkey 2>/dev/null)
    # R133: genkey/pubkey 失败（二进制半截损坏 — 闪存撕裂族，[ -x ] 只验执行位
    # 挡不住，沙箱截断 ELF 复现 exit 126 输出空）时 PUB 为空，原逻辑照样把
    # "PublicKey = "（空值）追加进 wg0.conf 并回 ok:true 发放全空凭据的废客户端
    # conf — R114 已实证空值行让 setconf/syncconf 解析必败（conf 中毒：此后
    # 所有 WG 写端点静默失效、重启后隧道起不来）。toggle_psk 的 R114 守卫
    # 同款 _is_b64key 验证生成值；PUB 合法即证 PRIV 合法（pubkey 拒绝坏输入）
    _is_b64key "$PUB" || err "wg genkey/pubkey 失败（wg 工具损坏或异常）— 未写入任何改动"
    # 性能：单 awk 替代 grep|awk|head（每处 3→1 fork）
    SVR_PRIV=$(awk 'tolower($0) ~ /privatekey/ { print $NF; exit }' /data/other/wg/wg0.conf)
    SVR_PUB=$(echo "$SVR_PRIV" | /data/other/wg/wg pubkey 2>/dev/null)
    # R148: R133 只验了新生成的客户端 PUB，服务端派生的 SVR_PUB 漏网 —
    # wg0.conf 缺失/损坏 PrivateKey 行（手编误删、闪存撕裂族）时 SVR_PUB 为空，
    # 原逻辑照样追加 [Peer] 进 wg0.conf 并 ok:true 发放 "PublicKey = "（空值）
    # 的废客户端 conf（客户端导入即失败，且服务端没私钥隧道本就起不来 —
    # 双重假成功，沙箱去掉 PrivateKey 行复现）。err-before-write：写前拦截
    _is_b64key "$SVR_PUB" || err "wg0.conf 缺失或损坏 PrivateKey（无法派生服务端公钥）— 未写入任何改动"
    LISTEN=$(awk 'tolower($0) ~ /listenport/ { print $NF; exit }' /data/other/wg/wg0.conf)
    # R116: wg_get 同款 — 手编 conf 的坏 ListenPort 会原样进客户端 conf 的
    # Endpoint 端口（如 :"51820"），客户端导入直接失败；守卫后回落 51820
    case "$LISTEN" in *[!0-9]*) LISTEN="" ;; esac

    # PSK 生成（可选）
    PSK_BLOCK_SERVER=""
    PSK_BLOCK_CLIENT=""
    PSK_VAL=""
    if [ "$USE_PSK" = "1" ]; then
        PSK_VAL=$(/data/other/wg/wg genpsk 2>/dev/null)
        # R133: toggle_psk 的 R114 genpsk 守卫在 add_peer 的 psk 路径漏网 —
        # 空值时 "PresharedKey = " 同为 conf 中毒行（沙箱同复现）
        _is_b64key "$PSK_VAL" || err "wg genpsk 失败（wg 工具损坏或异常）— 未写入任何改动"
        PSK_BLOCK_SERVER="
PresharedKey = $PSK_VAL"
        PSK_BLOCK_CLIENT="
PresharedKey = $PSK_VAL"
    fi

    # R132: 追加失败（ENOSPC/只读 — 沙箱只读 conf 复现）原来不看退出码，照样
    # syncconf + ok:true 把 client_conf（含可选 psk）发给用户 — 服务端根本没有
    # 这个 peer，客户端配上后永久握手失败（R131 wg_toggle_psk「发放从未落盘的
    # psk」同族，三处 cat >> wg0.conf 全部漏网）。append 结构保持（R128 判定：
    # 非 O_TRUNC 不毁存量 peer，不翻案），只补退出码检查：失败诚实 err，
    # 不跑 syncconf、不发放任何配置
    # R164: 半截回滚 — R132 只补了 err，但 ENOSPC 下 cat 是部分写入（真 dispatch
    # 满盘沙箱复现：留下无头 "[Peer]" 半截块），err 完 conf 已中毒：此后所有
    # syncconf 静默失败、重启后隧道起不来。失败先 dd 截回原长再 err（conf 如初）
    _apw_snap /data/other/wg/wg0.conf
    cat >> /data/other/wg/wg0.conf <<EOF 2>/dev/null || { _apw_undo; err "wg0.conf 写入失败（磁盘满/只读？）— peer 未添加（半截已回滚），未发放客户端配置"; }

[Peer]
# Name: $NAME (mode: $MODE)
PublicKey = $PUB$PSK_BLOCK_SERVER
AllowedIPs = $IP
PersistentKeepalive = 25
EOF

    LAN_IP=$(uci -q get network.lan.ipaddr 2>/dev/null)
    LAN_IP=${LAN_IP%%/*}
    _is_ip4 "$LAN_IP" || LAN_IP="192.168.31.1"
    LAN_NET="${LAN_IP%.*}.0/24"
    WG_EP1=$(uci -q get wan2admin.wg.endpoint 2>/dev/null)
    [ -z "$WG_EP1" ] && WG_EP1="your-domain.example.com"

    # 客户端 AllowedIPs 根据 mode
    if [ "$MODE" = "full" ]; then
        ALLOWED_CLIENT="0.0.0.0/0, ::/0"
    else
        ALLOWED_CLIENT="$LAN_NET, 10.10.0.0/24"
    fi

    CLIENT_CONF="[Interface]
PrivateKey = $PRIV
Address = $IP
DNS = $LAN_IP
MTU = 1280

[Peer]
PublicKey = $SVR_PUB$PSK_BLOCK_CLIENT
Endpoint = ${WG_EP1}:${LISTEN:-51820}
AllowedIPs = $ALLOWED_CLIENT
PersistentKeepalive = 25"

    /data/other/wg/wg syncconf wg0 /data/other/wg/wg0.conf 2>/dev/null

    out_json
    printf '{"ok":true,"client_conf":"%s","mode":"%s","psk":%s}' \
        "$(echo "$CLIENT_CONF" | jesc)" "$MODE" "$([ "$USE_PSK" = "1" ] && echo true || echo false)"
    ;;

wg_next_ip)
    # 自动找下一个可用 IP（10.10.0.x）
    # 性能：原来 2×(grep|grep) 读 conf + seq + 循环内每候选 echo|grep（IP 段用满时
    # 最坏 ~500 fork）+ 末尾 grep -c ≈ 常态 10+ fork → 单 awk 一遍（提取已用 IP、
    # 找首个空洞、计数全在 awk 内），固定 1 fork
    out_json
    WGC=/data/other/wg/wg0.conf; [ -f "$WGC" ] || WGC=/dev/null
    OUT=$(awk '
        /^Address/ {
            if (match($0, /10\.10\.0\.[0-9]+/)) taken[substr($0, RSTART, RLENGTH)] = 1
            next
        }
        /AllowedIPs/ {
            # 与原 grep -oE 链一致：每行只取首个 AllowedIPs 段里的首个 10.10.0.x
            if (match($0, /AllowedIPs[ =]*[0-9.]+/)) {
                s = substr($0, RSTART, RLENGTH)
                if (match(s, /10\.10\.0\.[0-9]+/)) {
                    taken[substr(s, RSTART, RLENGTH)] = 1
                    used++
                }
            }
        }
        END {
            next_ip = "-"
            for (i = 2; i <= 254; i++) {
                c = "10.10.0." i
                if (!(c in taken)) { next_ip = c; break }
            }
            printf "%s %d", next_ip, used + 0
        }
    ' "$WGC" 2>/dev/null)
    NEXT=${OUT% *}; USED_C=${OUT##* }
    # R123: 满段（253 个全占）时 NEXT 为空，旧输出 "next_ip":"/32" —— JS 里
    # "/32" 是真值，前端把 /32 填进 IP 框还弹"✓ 自动分配 /32"假成功；
    # 空池必须回真空串让前端走"已用满"分支
    if [ "$NEXT" = "-" ] || [ -z "$NEXT" ]; then
        printf '{"next_ip":"","used":%d}' "${USED_C:-0}"
    else
        printf '{"next_ip":"%s/32","used":%d}' "$NEXT" "${USED_C:-0}"
    fi
    ;;

wg_batch_add)
    # 一次创建 N 个 peer：prefix-1, prefix-2, ... + 连续 IP
    # 用途：给一家人 / 一个团队批量发 WG 客户端
    PREFIX=$(P prefix)
    COUNT=$(P count)
    START_IP=$(P start_ip)
    [ -z "$PREFIX" ] || [ -z "$COUNT" ] && err "prefix 和 count 都要填"
    # 性能：内建校验替代 echo|grep（省 2 fork）
    case "$PREFIX" in ''|*[!a-zA-Z0-9_-]*) err "prefix 只允许字母数字-_（≤24 字符）" ;; esac
    [ "${#PREFIX}" -le 24 ] || err "prefix 只允许字母数字-_（≤24 字符）"
    # 安全：case 白名单替代 test 范围判断 —— test 把 09 当十进制放行，但下方
    # $((START+COUNT-1)) 按八进制解析：09 直接 arithmetic error 持锁中断，
    # 010 被静默算成 8 个 peer（同 start_ip 前导零问题，实测复现）
    case "$COUNT" in [1-9]|10) ;; *) err "count 应在 1-10" ;; esac
    [ ! -x /data/other/wg/wg ] && err "wg 工具不存在"

    # 🔒 整批用 1 个锁 — N 个 peer 全部成功或失败，不会跟其它请求交错
    wg_lock

    # 性能：单 awk 替代 grep|awk|head（每处 3→1 fork）
    SVR_PRIV=$(awk 'tolower($0) ~ /privatekey/ { print $NF; exit }' /data/other/wg/wg0.conf)
    SVR_PUB=$(echo "$SVR_PRIV" | /data/other/wg/wg pubkey 2>/dev/null)
    # R148: wg_add_peer 同轮同修 — conf 缺 PrivateKey 时批量 N 个 peer 全部
    # 追加成功且发放 N 份 "PublicKey = " 空值废 conf（假成功 ×N，沙箱复现）；
    # 此处在整批暂存/追加之前拦截，conf 一字未动
    _is_b64key "$SVR_PUB" || err "wg0.conf 缺失或损坏 PrivateKey（无法派生服务端公钥）— 未写入任何改动"
    LISTEN=$(awk 'tolower($0) ~ /listenport/ { print $NF; exit }' /data/other/wg/wg0.conf)
    # R116: wg_add_peer 同款守卫 — 坏 ListenPort 回落 51820 而非进客户端 conf
    case "$LISTEN" in *[!0-9]*) LISTEN="" ;; esac
    LISTEN=${LISTEN:-51820}

    # 找起始 IP
    if [ -z "$START_IP" ]; then
        USED=$(grep -oE 'AllowedIPs[ =]*[0-9.]+' /data/other/wg/wg0.conf 2>/dev/null | grep -oE '10\.10\.0\.[0-9]+$')
        MAX=1
        for u in $USED; do
            n=${u##*.}   # 性能：参数扩展替代 echo|cut（每个已有 peer 省 2 fork）
            # 手编/历史 conf 里 10.10.0.09 一类前导零：MAX=09 会让下方 $((MAX+1))
            # 按八进制 arithmetic error 持锁中断 —— 跳过（这类条目本身已被
            # inet_pton 拒收，conf 已坏，此处只保证 API 仍回干净 JSON）
            case "$n" in 0?*) continue ;; esac
            [ "$n" -gt "$MAX" ] 2>/dev/null && MAX=$n
        done
        START=$((MAX + 1))
    else
        # 内建校验 + 提取（原 echo|grep|cut 3 fork）；顺带收紧：只接受 10.10.0.X[/nn]
        # 安全：X 必须 2-254 且禁前导零 —— 旧模式 [0-9][0-9] 放行 09：ash 算术把
        # 前导零当八进制，$((START+...)) 遇 09 直接 arithmetic error 中断脚本
        # （持锁中途死、前端收空响应）；011 则被静默算成 9，peer 建到错误 IP 上
        _SI=${START_IP%%/*}
        case "$_SI" in
            10.10.0.[2-9]|10.10.0.[1-9][0-9]|10.10.0.1[0-9][0-9]|10.10.0.2[0-4][0-9]|10.10.0.25[0-4]) START=${_SI##*.} ;;
            *) err "start_ip 必须形如 10.10.0.X（X=2-254，禁前导零）" ;;
        esac
    fi

    # 检查不会超过 254
    END=$((START + COUNT - 1))
    [ "$END" -gt 254 ] && err "start_ip + count 超出 10.10.0.254"

    # R108: 显式 start_ip 可与现有 peer 区间重叠（自动路径 MAX+1 天然无冲突）——
    # 重复 AllowedIP 静默抢路由（同 wg_add_peer），批量前整段查一遍
    _CONFLICT=$(awk -v s="$START" -v e="$END" '
        /^(AllowedIPs|Address)[ \t]*=/ {
            line = $0; sub(/^[^=]*=[ \t]*/, "", line)
            n = split(line, arr, ",")
            for (i = 1; i <= n; i++) {
                a = arr[i]; gsub(/[ \t]/, "", a); sub(/\/.*$/, "", a)
                if (a ~ /^10\.10\.0\.[0-9]+$/) {
                    oct = substr(a, 9) + 0
                    if (oct >= s + 0 && oct <= e + 0) { print a; exit }
                }
            }
        }
    ' /data/other/wg/wg0.conf 2>/dev/null)
    [ -n "$_CONFLICT" ] && err "IP 区间 10.10.0.$START-10.10.0.$END 与现有 peer 冲突（$_CONFLICT 已占用）"

    PEERS_JSON=""
    # R132: 原来逐 peer 直接 cat >> wg0.conf 且不看退出码 — 追加失败（ENOSPC/
    # 只读）照样 ok:true 把 N 份 client conf 发给用户（服务端一个 peer 都没写上，
    # 全部永久握手失败 — wg_add_peer 同轮同修）；且第 k 个失败时前 k-1 个已进
    # conf，留半截批次。改为先在 /tmp（ramfs）攒整批 peer 块，末尾单次追加：
    # 任一步失败诚实 err 且 conf 一字未动，成功则整批入列（字节与逐次追加
    # 全等 — 沙箱 cmp 实证）。append 结构保持（R128 判定不翻案），
    # 闪存 write 顺带从 N 次并成 1 次
    LAN_IP=$(uci -q get network.lan.ipaddr 2>/dev/null)
    LAN_IP=${LAN_IP%%/*}
    _is_ip4 "$LAN_IP" || LAN_IP="192.168.31.1"
    LAN_NET="${LAN_IP%.*}.0/24"
    WG_EP1=$(uci -q get wan2admin.wg.endpoint 2>/dev/null)
    [ -z "$WG_EP1" ] && WG_EP1="your-domain.example.com"
    _WGB="/tmp/.wg_batch.$$"
    rm -f "$_WGB" 2>/dev/null
    i=0
    while [ "$i" -lt "$COUNT" ]; do
        IDX=$((START + i))
        NAME="${PREFIX}-$((i + 1))"
        IP="10.10.0.${IDX}/32"
        PRIV=$(/data/other/wg/wg genkey 2>/dev/null)
        PUB=$(echo "$PRIV" | /data/other/wg/wg pubkey 2>/dev/null)
        # R133: add_peer 同轮同修 — 二进制损坏时 N 个 "PublicKey = " 空值块一次
        # 全进 conf（中毒 ×N）且 ok:true 发放 N 份全空废 conf；失败时 conf
        # 一字未动（整批暂存还没追加），暂存文件即时清理
        _is_b64key "$PUB" || { rm -f "$_WGB" 2>/dev/null; err "wg genkey/pubkey 失败（wg 工具损坏或异常）— 未创建任何 peer"; }

        cat >> "$_WGB" <<EOF 2>/dev/null || { rm -f "$_WGB" 2>/dev/null; err "临时文件写入失败（/tmp 异常）— 未创建任何 peer"; }

[Peer]
# Name: $NAME
PublicKey = $PUB
AllowedIPs = $IP
PersistentKeepalive = 25
EOF

        CONF="[Interface]
PrivateKey = $PRIV
Address = $IP
DNS = $LAN_IP
MTU = 1280

[Peer]
PublicKey = $SVR_PUB
Endpoint = ${WG_EP1}:${LISTEN}
AllowedIPs = $LAN_NET, 10.10.0.0/24
PersistentKeepalive = 25"
        PEERS_JSON="${PEERS_JSON:+$PEERS_JSON,}{\"name\":\"$NAME\",\"ip\":\"$IP\",\"pub\":\"$PUB\",\"conf\":\"$(echo "$CONF" | jesc)\"}"
        i=$((i + 1))
    done
    # R132: 整批单次追加 — 失败时 conf 一字未动，不发放任何客户端配置
    # R164: 半截回滚（add_peer 同轮同修）— ENOSPC 下 cat 部分写入，「一字未动」
    # 原来并不成立（半截 [Peer] 块中毒 conf），失败先 dd 截回原长再 err
    _apw_snap /data/other/wg/wg0.conf
    cat "$_WGB" >> /data/other/wg/wg0.conf 2>/dev/null || {
        _apw_undo
        rm -f "$_WGB" 2>/dev/null
        err "wg0.conf 写入失败（磁盘满/只读？）— 未创建任何 peer（半截已回滚），未发放客户端配置"
    }
    rm -f "$_WGB" 2>/dev/null

    /data/other/wg/wg syncconf wg0 /data/other/wg/wg0.conf 2>/dev/null
    out_json
    printf '{"ok":true,"created":%s,"peers":[%s]}' "$COUNT" "$PEERS_JSON"
    ;;

wg_export_all)
    # 列出所有 peer + 它们的 AllowedIPs（不含私钥 — 服务端早就丢了）
    out_json
    # R202: 补 error 字段 — 前端 wgExportAll 对 ok:false 只能展示 r.error，
    # 原响应无此字段时用户只看到笼统「导出失败」（wg_get 对缺 conf 不报错，
    # WG 页照常渲染导出按钮，此分支从 UI 可达）
    [ ! -f /data/other/wg/wg0.conf ] && { printf '{"ok":false,"error":"wg0.conf 不存在（WireGuard 尚未初始化）","peers":[]}'; exit 0; }
    # R115 确定性 bug（初版即有，沙箱 6 peer 复现只出 1 条）：原来的块冲刷规则
    # `in_peer && /^\[/` 永远够不到连续的 [Peer] 行 — 开头的 /^\[Peer\]/ 规则
    # 先命中并 next，还顺手清掉上一个 peer 攒的字段 → 除最后一个（END 兜底）外
    # 全部静默丢弃，"导出全部 peer 摘要"表格从来只有一行。改为遇到新块先 flush
    # 再重置；顺带补 name/ip/pub 的反斜杠与控制字符转义（原来只转 " —
    # SSH 手编含 \ 的名字会产出非法 JSON，同 jesc 口径）
    PEERS=$(awk '
        BEGIN{ ORS=""; first=1 }
        function esc(s) {
            gsub(/[\001-\037]/, "", s)
            gsub(/\\/, "\\\\", s); gsub(/"/, "\\\"", s)
            return s
        }
        function flush() {
            if (in_peer && pub) {
                if (!first) print ",";
                printf "{\"name\":\"%s\",\"ip\":\"%s\",\"pub\":\"%s\"}", esc(name), esc(ip), esc(pub);
                first=0;
            }
            in_peer=0; name=""; pub=""; ip="";
        }
        /^\[Peer\]/ { flush(); in_peer=1; next }
        in_peer && /^# Name:/ { name=$3; next }
        in_peer && /^PublicKey/ { pub=$3; next }
        # R118: 取 = 右侧整值而非 $3 — 多 CIDR 行（AllowedIPs = 10.10.0.3/32, fd10::3/128）
        # $3 只到首个空格，导出摘要变成 "10.10.0.3/32,"（尾逗号悬挂 + 第二段静默丢失）。
        # 同文件 _wg_ip_taken / wg_batch_add 冲突检查早已按逗号拆全值，唯导出漏网
        in_peer && /^AllowedIPs/ { ip=$0; sub(/^[^=]*=[ \t]*/, "", ip); next }
        in_peer && /^\[/ { flush(); next }
        END { flush() }
    ' /data/other/wg/wg0.conf)
    printf '{"ok":true,"peers":[%s]}' "$PEERS"
    ;;

# ============ WG 健康检查（继承 家庭网络/app/lib.py:router_ping_peers）============
# 从路由器本地 ping 每个 peer 的 10.10.0.x，看谁实际在线
# on-demand，不开页面 0 占用
wg_ping_peers)
    out_json
    [ ! -f /data/other/wg/wg0.conf ] && { printf '{"ok":true,"peers":[]}'; exit 0; }
    # 取所有 peer 的 IP（AllowedIPs 第一个 IP，去 CIDR）
    # 用 | 分隔，比 tab 更可靠（IFS=$'\t' 在 BusyBox ash 下不可移植）
    # 并发安全：用 PID 后缀，避免并行 CGI 互相截断/删除对方的 temp 文件
    TMPF="/tmp/_wg_peer_ips.$$"
    PDIR="/tmp/_wg_ping.$$"
    trap "rm -rf $TMPF $PDIR" EXIT
    # R246: /tmp 满时两步基建全静默失败却照回 ok:true — mkdir ENOSPC 后 ping
    # 无处落盘、TMPF 创建失败（或 busybox awk ENOSPC 下 exit 0 写出空/半截
    # 清单）让两个 read 循环整体跳过/漏 peer，端点对着有 peer 的 conf 捏造
    # {"ok":true,"peers":[]}（前端渲染「没有 peer」）或缺员名单当完整 —
    # 恰在 /tmp 满最需要排障时说谎（R190/R200 write-fail≠ok:true 家族的
    # 只读诊断侧漏网；R232 proc_list 撕裂快照同思想。chroot 满盘沙箱复现：
    # 2 peer conf → peers:[]）。mkdir 验 -d、清单走全仓统一哨兵尾行 +
    # tmp_ok（0 字节 / 半截撕裂 / 文件缺席三形态一并拦下），失败诚实报错
    # （err 的 exit 经既有 EXIT trap 清理残件）；健康路径 tmp_ok 原地截掉
    # 哨兵，清单与响应逐字节不变
    mkdir -p "$PDIR" 2>/dev/null
    [ -d "$PDIR" ] || err "临时目录创建失败（/tmp 满或只读？）— 未执行 ping，请先释放 /tmp 空间"
    PEERS=""
    awk '
        BEGIN { name=""; ip="" }
        /^\[Peer\]/ { if (ip != "") print name "|" ip; name=""; ip=""; next }
        /^# Name:/ { name=$3; next }
        /^AllowedIPs/ {
            split($3, a, "/")
            split(a[1], b, ",")
            ip = b[1]
            next
        }
        END { if (ip != "") print name "|" ip; print "#WAN2ADMIN_TMP_EOF" }
    ' /data/other/wg/wg0.conf > "$TMPF" 2>/dev/null
    tmp_ok "$TMPF" || err "peer 清单暂存失败（/tmp 满？）— 未执行 ping，请先释放 /tmp 空间"
    # R106 确定性 bug：原来逐 peer 串行 ping -c 5 —— 在线 peer ~4.1s、离线 peer ~5s，
    # 3 个以上 peer（尤其含离线的，恰是最需要 ping 的场景）总耗时必超前端 15s abort，
    # 按钮永远转圈失败。改两遍扫：pass-1 全部 ping 后台并发（& + wait，无 nohup/setsid，
    # 铁律不违），pass-2 按原顺序聚合 —— 墙钟从 4-5s×N 降到 ~5s/批（≤20 并发一批，
    # 防 peer 极多时进程风暴）。输出 JSON 结构与顺序与原实现完全一致。
    # IP 已过白名单（10.10.0.X）→ 可安全作文件名；重复 AllowedIPs 也只是同名覆盖。
    _NJOB=0
    while IFS='|' read -r NAME IP; do
        [ -z "$IP" ] && continue
        # 严格校验 IP 防 ping 注入 — 内建 case 替代 echo|grep（每 peer 省 2 fork）
        case "$IP" in
            10.10.0.[0-9]|10.10.0.[0-9][0-9]|10.10.0.[0-9][0-9][0-9]) ;;
            *) continue ;;
        esac
        # 5 次采样，能看出抖动；on-demand，不影响日常性能。
        ping -c 5 -W 1 "$IP" > "$PDIR/$IP" 2>/dev/null &
        _NJOB=$((_NJOB + 1))
        [ "$_NJOB" -ge 20 ] && { wait; _NJOB=0; }
    done < "$TMPF"
    wait
    # R105: read -r — 无 -r 时反斜杠被解释，peer 名含 \ 会被吃掉/换行拼接
    while IFS='|' read -r NAME IP; do
        [ -z "$IP" ] && continue
        case "$IP" in
            10.10.0.[0-9]|10.10.0.[0-9][0-9]|10.10.0.[0-9][0-9][0-9]) ;;
            *) continue ;;
        esac
        # 性能：单 awk 解析 loss + rtt 三元组（原 sed|head + awk|awk|head + 3×echo|cut
        # + 3×echo|grep ≈ 15 fork/peer → 1 awk）。校验也在 awk 内做，非法值回退默认。
        set -- $(awk '
            /packet loss/ {
                for (i = 1; i <= NF; i++)
                    if ($i ~ /^[0-9]+%$/) { loss = $i; sub(/%/, "", loss) }
            }
            /round-trip|rtt/ {
                split($0, p, "= "); split(p[2], t, " "); split(t[1], q, "/")
                mn = q[1]; av = q[2]; mx = q[3]
            }
            END {
                if (loss !~ /^[0-9]+$/) loss = 100
                if (mn !~ /^[0-9.]+$/) mn = 0
                if (av !~ /^[0-9.]+$/) av = 0
                if (mx !~ /^[0-9.]+$/) mx = 0
                print loss, mn, av, mx
            }' "$PDIR/$IP" 2>/dev/null)
        LOSS=${1:-100}; RTT_MIN=${2:-0}; RTT_AVG=${3:-0}; RTT_MAX=${4:-0}
        if [ "$LOSS" -lt 100 ] 2>/dev/null; then
            ALIVE=true
        else
            ALIVE=false
        fi
        # 安全：NAME 来自 wg0.conf — 可能含奇怪字符，jesc 兜底
        NAME_E=$(printf '%s' "${NAME:-unnamed}" | jesc)
        PEERS="${PEERS:+$PEERS,}{\"name\":\"$NAME_E\",\"ip\":\"$IP\",\"alive\":$ALIVE,\"loss_pct\":$LOSS,\"rtt_min_ms\":$RTT_MIN,\"rtt_ms\":$RTT_AVG,\"rtt_max_ms\":$RTT_MAX}"
    done < "$TMPF"
    rm -rf "$TMPF" "$PDIR"
    printf '{"ok":true,"peers":[%s]}' "$PEERS"
    ;;

# ============ WG 从已有 conf 导入 peer（继承 lib.py:import_keypair_from_conf）============
# 场景：旧客户端 conf 已存在 → 把那个 [Peer] 块追加到服务端 wg0.conf
# 只需要 pubkey + IP（私钥保留在客户端，服务端不存）
wg_import_peer)
    PUB=$(P pubkey)
    IP=$(P ip)
    NAME=$(P name)
    PSK=$(P psk)  # 可选
    [ -z "$PUB" ] && err "缺 pubkey"
    _is_b64key "$PUB" || err "pubkey 格式错"
    [ -z "$IP" ] && err "缺 ip"
    # 安全+性能：旧正则 [0-9]+ 放行 10.10.0.999 / 10.10.0.09（inet_pton 拒收 →
    # 写入后 wg syncconf 永久静默失败），且 10.10.0.09 会绕过 _wg_ip_taken 对
    # 10.10.0.9 的字符串占用检查。内建校验顺带替代 echo|grep（省 2 fork）。
    _IPA=${IP%%/*}
    case "$IP" in "$_IPA"|"$_IPA/32") ;; *) err "ip 必须形如 10.10.0.X 或 10.10.0.X/32" ;; esac
    case "$_IPA" in 10.10.0.*) ;; *) err "ip 必须形如 10.10.0.X 或 10.10.0.X/32" ;; esac
    _is_ip4 "$_IPA" || err "ip 必须形如 10.10.0.X（X=0-255、禁前导零）"
    IP="${_IPA}/32"
    [ -z "$NAME" ] && NAME="imported"
    _charset_len "$NAME" 'a-zA-Z0-9_-' 1 32 || err "name 只允许字母数字-_（≤32 字符）"
    # 🔒 锁 wg0.conf — 去重检查 + append 必须原子（防 TOCTOU）
    wg_lock
    # 去重：已存在同 pubkey 拒绝
    grep -q "$PUB" /data/other/wg/wg0.conf 2>/dev/null && err "该 pubkey 已存在于 wg0.conf"
    # 拒绝服务端自身公钥：客户端 conf 里唯一的 PublicKey 行是 [Peer] 块内的
    # 服务端公钥（前端导入框的示例就是整份客户端 conf，正好取到它）——
    # 内核拒绝 self-key peer → syncconf 整体失败（conf 中毒，同 IP 中毒一类），
    # 且 wg0.conf 只存服务端私钥，上面的 grep 去重查不到派生公钥
    if [ -x /data/other/wg/wg ]; then
        _SVRK=$(awk 'tolower($0) ~ /privatekey/ { print $NF; exit }' /data/other/wg/wg0.conf 2>/dev/null)
        [ -n "$_SVRK" ] && [ "$PUB" = "$(printf '%s' "$_SVRK" | /data/other/wg/wg pubkey 2>/dev/null)" ] && \
            err "这是服务端自己的公钥（客户端 conf 的 [Peer] 块）— 需要客户端公钥：用客户端 PrivateKey 执行 wg pubkey 得到"
    fi
    # R108: 同 wg_add_peer — 重复 AllowedIP 静默抢路由，导入前查占用
    _wg_ip_taken "${IP%%/*}" && err "IP ${IP%%/*} 已被现有 peer 或服务端占用"

    PSK_BLOCK=""
    if [ -n "$PSK" ]; then
        _is_b64key "$PSK" || err "psk 格式错"
        PSK_BLOCK="
PresharedKey = $PSK"
    fi

    # R132: wg_add_peer 同轮同修 — 追加失败原来照样回「已导入」+ syncconf，
    # 用户以为客户端已可连（服务端根本没有这个 peer）。失败诚实 err
    # R164: 半截回滚（add_peer 同轮同修）— ENOSPC 部分写入留无头 [Peer] 块
    # 中毒 conf（真 dispatch 满盘沙箱复现），失败先 dd 截回原长再 err
    _apw_snap /data/other/wg/wg0.conf
    cat >> /data/other/wg/wg0.conf <<EOF 2>/dev/null || { _apw_undo; err "wg0.conf 写入失败（磁盘满/只读？）— peer 未导入（半截已回滚）"; }

[Peer]
# Name: $NAME (imported)
PublicKey = $PUB$PSK_BLOCK
AllowedIPs = $IP
PersistentKeepalive = 25
EOF

    /data/other/wg/wg syncconf wg0 /data/other/wg/wg0.conf 2>/dev/null
    out_json
    printf '{"ok":true,"name":"%s","ip":"%s"}' "$NAME" "$IP"
    ;;

# ============ WG 移除 / 添加 PSK（继承 lib.py:router_remove_peer_psk）============
# 在已有 peer 上动态 toggle PresharedKey
wg_toggle_psk)
    PUB=$(P pubkey)
    ACTION=$(P op)  # add | remove
    [ -z "$PUB" ] && err "缺 pubkey"
    _is_b64key "$PUB" || err "pubkey 格式错"
    case "$ACTION" in add|remove) ;; *) err "op 必须 add 或 remove" ;; esac
    # 🔒 锁 wg0.conf — read-modify-write 必须独占
    wg_lock
    grep -q "$PUB" /data/other/wg/wg0.conf 2>/dev/null || err "未找到该 peer"

    PSK_VAL=""
    if [ "$ACTION" = "add" ]; then
        PSK_VAL=$(/data/other/wg/wg genpsk 2>/dev/null)
        # R114: genpsk 失败（wg 二进制缺失/损坏）时 PSK_VAL 为空，原逻辑照样把
        # "PresharedKey = "（空值）写进 wg0.conf 并回 ok:true + psk:"" — conf 中毒：
        # wg setconf/syncconf 解析必败，重启后隧道起不来（busybox 沙箱实测复现）。
        # 同族端点早有防线（wg_add_peer 开头 [ -x ] err、wg_del_peer syncconf 前
        # [ -x ]），唯独本写路径裸奔。写入前验证密钥格式，失败即中止，conf 一字未动。
        _is_b64key "$PSK_VAL" || err "wg genpsk 失败（wg 工具缺失或异常）— 未写入任何改动"
    fi

    # R131: 原来 `awk && mv || rm` 后不看结果直接 ok:true — 两类假成功（沙箱复现）：
    # ① awk/mv 失败（ENOSPC/权限）时 add 照样把 psk 回给用户，客户端配上后握手
    #   永久失败（服务端根本没写入）；remove 则报「已移除」实际 PSK 还在。
    # ② remove 目标 peer 本无 PresharedKey（幂等重点）时 awk 输出字节全等，照样
    #   tmp+mv 整文件重写 wg0.conf 闪存 — R130 十站点收口同族漏网（第十一站）。
    # 写失败 err 中止（conf 一字未动）；cmp 零变更门：remove 幂等零写回 ok，
    # add 全等 = PublicKey 行没插进去（面板 conf 不可能，R115 手编异形家族）→
    # 诚实报错而非发放从未落盘的 psk。awk 解析逻辑一字未动（R115 判定不翻案）
    awk -v target="$PUB" -v op="$ACTION" -v psk="$PSK_VAL" '
        BEGIN { in_match=0 }
        /^\[Peer\]/ { in_match=0; print; next }
        /^PublicKey/ {
            print
            if ($3 == target) {
                in_match = 1
                if (op == "add") print "PresharedKey = " psk
            }
            next
        }
        in_match && /^PresharedKey/ {
            if (op == "add") { in_match=0; next }   # 覆盖（add 已经在 PublicKey 后插）
            else { in_match=0; next }                # remove 直接跳过这行
        }
        { print }
        END { print "#WAN2ADMIN_TMP_EOF" }
    ' /data/other/wg/wg0.conf > "/data/other/wg/.wg0.new.$$" || {
        rm -f "/data/other/wg/.wg0.new.$$" 2>/dev/null
        err "wg0.conf 重写失败（读写异常）— 配置未动，PSK 未变更"
    }
    # R163: tmp_ok — ENOSPC 下 awk exit 0 写出空/半截 tmp，R131 的 err 链只挡
    # awk 非零退出，空 tmp 会穿过 cmp 门被 mv 成真身（全 peer 蒸发 + syncconf
    # 装载空配置）。尾行完整性验证后原地截掉，失败即 err（conf 一字未动）
    tmp_ok "/data/other/wg/.wg0.new.$$" || {
        rm -f "/data/other/wg/.wg0.new.$$" 2>/dev/null
        err "wg0.conf 写入不完整（磁盘满？）— 配置未动，PSK 未变更"
    }
    if cmp -s "/data/other/wg/.wg0.new.$$" /data/other/wg/wg0.conf 2>/dev/null; then
        rm -f "/data/other/wg/.wg0.new.$$" 2>/dev/null
        [ "$ACTION" = "add" ] && err "未能定位该 peer 的 PublicKey 行（conf 或为手编异形）— 未写入任何改动"
    else
        mv "/data/other/wg/.wg0.new.$$" /data/other/wg/wg0.conf || {
            rm -f "/data/other/wg/.wg0.new.$$" 2>/dev/null
            err "wg0.conf 落盘失败 — 原配置未动，PSK 未变更"
        }
    fi

    # syncconf 保持无条件跑（wg_del_peer R130 同款：运行时对齐语义不变）
    /data/other/wg/wg syncconf wg0 /data/other/wg/wg0.conf 2>/dev/null
    out_json
    if [ "$ACTION" = "add" ]; then
        printf '{"ok":true,"op":"add","psk":"%s","msg":"客户端也需要在 [Peer] 块加 PresharedKey = ...，否则握手会失败"}' "$PSK_VAL"
    else
        printf '{"ok":true,"op":"remove"}'
    fi
    ;;

wg_del_peer)
    PUB=$(P pubkey)
    [ -z "$PUB" ] && err "缺 pubkey"
    # 安全：WG pubkey 是 base64(32 bytes) = 44 字符（最后通常是 =）
    # 严格校验，防 awk -v 解释反斜杠 / 防奇怪字符通过
    _is_b64key "$PUB" || err "pubkey 格式错"
    # 🔒 锁 wg0.conf — read-modify-write 必须独占
    wg_lock
    awk -v target="$PUB" '
        BEGIN{skip=0; buf=""}
        /^\[Peer\]/ {
            # 🔥 BUG 修：之前 `if (buf != "")` 漏掉 `&& !skip` — 中间被标 skip 的 peer 没真删
            # 跑遍只删最后一个匹配 peer，靠前的全留下！wg_get 也会继续列出它
            if (buf != "" && !skip) print buf
            buf=$0; skip=0; next
        }
        /^PublicKey/ && buf!="" {
            if ($3==target) skip=1
            buf=buf"\n"$0; next
        }
        buf != "" { buf=buf"\n"$0; next }
        { print }
        END { if (buf != "" && !skip) print buf; print "#WAN2ADMIN_TMP_EOF" }
    ' /data/other/wg/wg0.conf > "/data/other/wg/.wg0.new.$$" || {
        rm -f "/data/other/wg/.wg0.new.$$" 2>/dev/null
        err "wg0.conf 重写失败（读写异常）— 配置未动，peer 未删除"
    }
    # R163: ① tmp_ok — ENOSPC 下 awk exit 0 写出空/半截 tmp，原「&& 链 + 恒
    # ok:true」会把含服务端私钥的 wg0.conf mv 成空壳、syncconf 随即撤光全部
    # peer（真 dispatch 满盘沙箱复现），验完整才 mv；② 写失败诚实报错（R131
    # toggle_psk 同口径）— 撤销接入报 ok:true 而 peer 还活着是安全性假成功。
    # R130 cmp 零变更门保持：pubkey 本不在 conf（双击删）零写直接 ok；
    # syncconf 保持无条件跑（运行时对齐语义不变）
    tmp_ok "/data/other/wg/.wg0.new.$$" || {
        rm -f "/data/other/wg/.wg0.new.$$" 2>/dev/null
        err "wg0.conf 写入不完整（磁盘满？）— 配置未动，peer 未删除"
    }
    if cmp -s "/data/other/wg/.wg0.new.$$" /data/other/wg/wg0.conf 2>/dev/null; then
        rm -f "/data/other/wg/.wg0.new.$$" 2>/dev/null
    else
        mv "/data/other/wg/.wg0.new.$$" /data/other/wg/wg0.conf || {
            rm -f "/data/other/wg/.wg0.new.$$" 2>/dev/null
            err "wg0.conf 落盘失败 — 原配置未动，peer 未删除"
        }
    fi

    [ -x /data/other/wg/wg ] && /data/other/wg/wg syncconf wg0 /data/other/wg/wg0.conf 2>/dev/null
    out_json
    printf '{"ok":true}'
    ;;

*) _SEG_HIT=0 ;;
esac; _SEG_RC=$?; [ "$_SEG_HIT" = 1 ] && exit "$_SEG_RC"
_SEG_HIT=1
case "$ACTION" in

# ============ DDNS（dual-ddns.sh） ============
ddns_get)
    out_json
    # 状态变化慢，沿用 15s SWR。写完域名会 swr_invalidate。
    CACHE_F="$CACHE_DIR/ddns_get.json"
    P_into _force; FORCE=$_PV
    _ddns_compute() {
        dual_ddns_cron_on && RUN=true || RUN=false
        ZONE=$(dual_ddns_zone)
        MAINS=$(dual_ddns_mains)
        case "$ZONE" in *[!A-Za-z0-9.-]*|"") ZONE="" ;; esac
        W1=$(wan_status_raw wan);   W1=${W1#*|}; W1=${W1%%|*}
        W2=$(wan_status_raw wan_2); W2=${W2#*|}; W2=${W2%%|*}
        case "$W1" in *[!0-9.]*) W1="" ;; esac
        case "$W2" in *[!0-9.]*) W2="" ;; esac
        FAILOVER=false
        if [ -z "$W1" ] || ! mwan3 status 2>/dev/null | grep -q "interface wan is online"; then
            [ -n "$W2" ] && FAILOVER=true
        fi
        LAST=$(tail -n 1 /tmp/dual-ddns.log 2>/dev/null | jesc)
        DOMJSON=""
        _one() {
            NAME="$1"; ROLE="$2"
            CNAME=false
            IP=""
            if [ -f "/tmp/dual-ddns/cname.${NAME}" ]; then
                CNAME=true
            else
                # dual-ddns 按角色写 if_wan.ip / if_wan2.ip / main.ip；兼容旧版单域名 .ip
                case "$ROLE" in
                    wan1) _SF=/tmp/dual-ddns/if_wan.ip ;;
                    wan2) _SF=/tmp/dual-ddns/if_wan2.ip ;;
                    *)    _SF=/tmp/dual-ddns/main.ip ;;
                esac
                if [ -f "$_SF" ]; then
                    IP=$(cat "$_SF" 2>/dev/null || true)
                else
                    IP=$(cat "/tmp/dual-ddns/${NAME}.ip" 2>/dev/null || true)
                fi
                case "$IP" in *[!0-9.]*) IP="" ;; esac
            fi
            [ -n "$DOMJSON" ] && DOMJSON="$DOMJSON,"
            DOMJSON="$DOMJSON{\"name\":\"$NAME\",\"role\":\"$ROLE\",\"ip\":\"$IP\",\"cname\":$CNAME}"
        }
        if [ -n "$ZONE" ]; then
            _one "wan1.${ZONE}" wan1
            _one "wan2.${ZONE}" wan2
        fi
        for NAME in $MAINS; do
            echo "$NAME" | grep -qE '^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$' || continue
            _one "$NAME" main
        done
        printf '{"running":%s,"cron":%s,"interval":60,"wan_ip":"%s","wan2_ip":"%s","provider":"cloudflare","failover":%s,"ipv4":true,"ipv6":false,"domains":[%s],"last_log":"%s","script":"/data/usr/optimize/dual-ddns.sh"}' \
            "$RUN" "$RUN" "$W1" "$W2" "$FAILOVER" "$DOMJSON" "$LAST"
    }
    if [ -f "$CACHE_F" ] && [ "$FORCE" != "1" ]; then
        AGE=$((_NOW - $(date -r "$CACHE_F" +%s 2>/dev/null || echo 0)))
        cat "$CACHE_F"
        if [ "$AGE" -gt 15 ]; then
            swr_refresh "$CACHE_F" _ddns_compute "ddns_get"
        fi
        exit 0
    fi
    _ddns_compute | swr_sync_pipe "$CACHE_F"
    ;;

# 加一条跟随主线路的域名，写进 dual-ddns.sh 的 MAIN_DOMAINS 后立刻更新。
ddns_domain_add)
    DOM=$(P domain)
    [ -z "$DOM" ] && err "缺 domain"
    _has_nl "$DOM" && err "domain 格式错"
    NORM=$(dual_norm_domain "$DOM") || err "domain 格式错"
    [ -f "$DUAL_DDNS" ] || err "dual-ddns.sh 不存在"
    ddns_lock
    ZONE=$(dual_ddns_zone)
    MAINS=$(dual_ddns_mains)
    case "$NORM" in
        "wan1.${ZONE}"|"wan2.${ZONE}") err "这条由对应 WAN 口固定更新" ;;
    esac
    for n in $MAINS; do
        [ "$n" = "$NORM" ] && err "域名已在跟随列表"
    done
    set -- $MAINS
    [ "$#" -ge 20 ] && err "跟随域名最多 20 条"
    if [ -n "$MAINS" ]; then NEW="$MAINS $NORM"; else NEW="$NORM"; fi
    dual_ddns_write_mains "$NEW"
    dual_ddns_run
    swr_invalidate ddns_get.json
    out_json
    printf '{"ok":true,"domain":"%s"}' "$(printf '%s' "$NORM" | jesc)"
    ;;

# 从跟随列表删掉。不删 Cloudflare 上已经存在的记录，wan1/wan2 这两条删不掉。
ddns_domain_del)
    DOM=$(P domain)
    [ -z "$DOM" ] && err "缺 domain"
    _has_nl "$DOM" && err "domain 格式错"
    NORM=$(dual_norm_domain "$DOM") || err "domain 格式错"
    [ -f "$DUAL_DDNS" ] || err "dual-ddns.sh 不存在"
    ddns_lock
    ZONE=$(dual_ddns_zone)
    case "$NORM" in
        "wan1.${ZONE}"|"wan2.${ZONE}") err "WAN 口域名是固定的，不能从这里删" ;;
    esac
    MAINS=$(dual_ddns_mains)
    NEW=""
    FOUND=0
    for n in $MAINS; do
        if [ "$n" = "$NORM" ]; then
            FOUND=1
            continue
        fi
        NEW="$NEW $n"
    done
    NEW=${NEW# }
    [ "$FOUND" = 1 ] || err "不在跟随列表"
    [ -n "$NEW" ] || err "至少留一个跟随主线路的域名"
    dual_ddns_write_mains "$NEW"
    swr_invalidate ddns_get.json
    out_json
    printf '{"ok":true}'
    ;;

ddns_set_enable)
    err "dual-ddns 只更新 IPv4，没有这项开关"
    ;;

ddns_view_cfg)
    out_json
    # R312: 脱敏后再输出 — 旧 ddns-go 的 ddns_view_cfg 会遮 secret/password/token
    # 并照 redacted:true 返回；dual-ddns.sh 里 CF API token 等是 shell 变量赋值，
    # 直接 sed 全文输出会把 token 泄给面板却仍自称 redacted:true（假脱敏）。
    # 遮掉变量名含 TOKEN/SECRET/PASSWORD/KEY/AUTH 的赋值行，保持 redacted:true 名实相符。
    C=$(sed -n '1,220p' "$DUAL_DDNS" 2>/dev/null | awk '
        /^[A-Za-z_][A-Za-z0-9_]*=/ {
            name = $0; sub(/=.*/, "", name)
            if (toupper(name) ~ /TOKEN|SECRET|PASSWORD|PASSWD|KEY|AUTH/) {
                print name "=[REDACTED]"; next
            }
        }
        { print }
    ' | jesc)
    printf '{"conf":"%s","redacted":true}' "$C"
    ;;

ddns_restart)
    [ -x "$DUAL_DDNS" ] || err "dual-ddns.sh 不存在"
    dual_ddns_run
    swr_invalidate ddns_get.json
    out_json
    printf '{"ok":true}'
    ;;

*) _SEG_HIT=0 ;;
esac; _SEG_RC=$?; [ "$_SEG_HIT" = 1 ] && exit "$_SEG_RC"
_SEG_HIT=1
case "$ACTION" in

# ============ ShellCrash（继承 `crash` 菜单脚本核心功能） ============
# 设计：所有操作 on-demand；不引入 daemon；只读时直接读 cfg 文件，写时 sed -i
# 注意：case 内部不能有外层变量，每个 case body 自己设
crash_get)
    SHELLCRASH_DIR=$(_crash_dir)
    SHELLCRASH_CFG=$SHELLCRASH_DIR/configs/ShellCrash.cfg
    SHELLCRASH_PROV=$SHELLCRASH_DIR/configs/providers.cfg
    out_json
    CACHE_F="$CACHE_DIR/crash_get.json"
    P_into _force; FORCE=$_PV
    _crash_get_compute() {
    INSTALLED=false
    [ -x "$SHELLCRASH_DIR/start.sh" ] && INSTALLED=true
    set -- $(pgrep -f CrashCore 2>/dev/null); PID=${1:-}
    [ -n "$PID" ] && RUN=true || RUN=false
    SUB_COUNT=0
    [ -f "$SHELLCRASH_PROV" ] && SUB_COUNT=$(grep -cE '^[^#].*[[:space:]]https?://' "$SHELLCRASH_PROV" 2>/dev/null)
    _is_num "$SUB_COUNT" || SUB_COUNT=0
    AUTOSTART=false
    [ "$(uci -q get firewall.ShellCrash.enabled 2>/dev/null)" = "1" ] && AUTOSTART=true
    NGX_PROXY=false
    [ -f /etc/nginx/conf.d/7777.conf ] && grep -q '/clash/' /etc/nginx/conf.d/7777.conf 2>/dev/null && NGX_PROXY=true
    CDIR_ESC=$(_jesc_inline "$SHELLCRASH_DIR")
    CFG="$SHELLCRASH_CFG"; [ -f "$CFG" ] || CFG=/dev/null
    awk -F'=' -v inst="$INSTALLED" -v cdir="$CDIR_ESC" -v run="$RUN" -v pid="$PID" -v subs="$SUB_COUNT" -v auto="$AUTOSTART" -v ngx="$NGX_PROXY" '
        function clean(s) {
            s = substr(s, index(s, "=") + 1)
            gsub(/['\''"]/, "", s)
            gsub(/\\/, "\\\\", s)
            gsub(/\r/, "", s); gsub(/\t/, "\\t", s)
            gsub(/[\001-\010\013\014\016-\037]/, "?", s)
            return s
        }
        $1 == "redir_mod"      { mode = clean($0) }
        $1 == "dns_mod"        { dns  = clean($0) }
        $1 == "rule_link"      { rule = clean($0) }
        ($1 == "provider_temp_singbox" || $1 == "provider_temp_clash") && prov == "" { prov = clean($0) }
        $1 == "hostdir"        { hp = clean($0) }
        $1 == "db_port"        { dbp = clean($0) }
        $1 == "mix_port"       { mp = clean($0) }
        $1 == "redir_port"     { rp = clean($0) }
        $1 == "dns_port"       { dp = clean($0) }
        $1 == "tproxy_port"    { tp = clean($0) }
        $1 == "ipv6_redir"     { v6 = clean($0) }
        $1 == "cn_ip_route"    { cn = clean($0) }
        $1 == "quic_rj"        { quic = clean($0) }
        $1 == "common_ports"   { cports = clean($0) }
        $1 == "skip_cert"      { scert = clean($0) }
        $1 == "macfilter_type" { mft = clean($0) }
        $1 == "dns_fallback"   { dfb = clean($0) }
        $1 == "crashcore"      { core = clean($0) }
        $1 == "release_type"   { rtype = clean($0) }
        $1 == "Url"            { suburl = clean($0) }
        END {
            printf "{\"installed\":%s,\"crash_dir\":\"%s\",\"running\":%s,\"pid\":\"%s\",\"mode\":\"%s\",\"dns_mode\":\"%s\",\"rule_link\":\"%s\",\"provider\":\"%s\",\"hostdir\":\"%s\",\"sub_count\":%d,\"db_port\":\"%s\",\"mix_port\":\"%s\",\"redir_port\":\"%s\",\"dns_port\":\"%s\",\"tproxy_port\":\"%s\",\"ipv6_redir\":\"%s\",\"cn_ip_route\":\"%s\",\"quic_rj\":\"%s\",\"common_ports\":\"%s\",\"skip_cert\":\"%s\",\"macfilter_type\":\"%s\",\"dns_fallback\":\"%s\",\"crashcore\":\"%s\",\"release_type\":\"%s\",\"sub_url\":\"%s\",\"autostart\":%s,\"nginx_proxy\":%s}", \
                inst, cdir, run, pid, mode, dns, rule, prov, hp, subs + 0, \
                dbp, mp, rp, dp, tp, v6, cn, quic, cports, scert, mft, dfb, core, rtype, suburl, auto, ngx
        }
    ' "$CFG" 2>/dev/null
    }
    if [ -f "$CACHE_F" ] && [ "$FORCE" != "1" ]; then
        AGE=$((_NOW - $(date -r "$CACHE_F" +%s 2>/dev/null || echo 0)))
        cat "$CACHE_F"
        if [ "$AGE" -gt 10 ]; then
            swr_refresh "$CACHE_F" _crash_get_compute "crash_get"
        fi
        exit 0
    fi
    _crash_get_compute | swr_sync_pipe "$CACHE_F"
    ;;

crash_action)
    SHELLCRASH_DIR=$(_crash_dir)
    ACT=$(P act)
    case "$ACT" in
        start|stop|restart) ;;
        *) err "未知操作" ;;
    esac
    OUT=""
    if [ -x "$SHELLCRASH_DIR/start.sh" ]; then
        OUT=$("$SHELLCRASH_DIR/start.sh" "$ACT" 2>&1)
    else
        OUT="ShellCrash start.sh 不存在"
    fi
    # running/pid 变了 — 否则前端 1.5s 后重载命中 10s 缓存，停了仍显示「运行」
    # dashboard 的 svc.crash 状态卡同理（5s TTL + 轮询虽会自愈，但起停是强信号，现算一次值得）
    swr_invalidate crash_get.json
    swr_invalidate dashboard.json
    out_json
    # 按行截 50 行（不能按字节截 — UTF-8 中文会被切断破坏 JSON）
    printf '{"ok":true,"output":"%s"}' "$(printf '%s\n' "$OUT" | jesc_n 50)"
    ;;

# 订阅列表（providers.cfg 格式：<name> <url> 每行）
crash_subs_list)
    SHELLCRASH_PROV="$(_crash_dir)/configs/providers.cfg"
    out_json
    SUBS=""
    if [ -f "$SHELLCRASH_PROV" ]; then
        SUBS=$(awk '
            /^[[:space:]]*#/ { next }
            NF >= 2 && $2 ~ /^https?:\/\// {
                if (NR_REAL > 0) printf ","
                NR_REAL++
                name=$1; url=$2
                gsub(/[\001-\037]/, "", name); gsub(/[\001-\037]/, "", url)
                gsub(/\\/, "\\\\", name); gsub(/"/, "\\\"", name)
                gsub(/\\/, "\\\\", url);  gsub(/"/, "\\\"", url)
                printf "{\"name\":\"%s\",\"url\":\"%s\"}", name, url
            }
        ' "$SHELLCRASH_PROV" 2>/dev/null)
    fi
    printf '{"subs":[%s],"path":"%s"}' "$SUBS" "$(_jesc_inline "$SHELLCRASH_PROV")"
    ;;

# 添加订阅
crash_sub_add)
    SHELLCRASH_PROV="$(_crash_dir)/configs/providers.cfg"
    NAME=$(P name)
    URL=$(P url)
    [ -z "$NAME" ] || [ -z "$URL" ] && err "name 和 url 都要填"
    # name 白名单（防破坏 providers.cfg 格式 / 防 shell 注入）
    _charset_len "$NAME" 'a-zA-Z0-9_-' 1 32 || err "name 只允许字母数字-_（≤32 字符）"
    # url 白名单（http/https，不含空格 / 引号 / 反引号 / 控制字符）
    _has_nl "$URL" && err "url 格式错（仅 http/https，且不含空白或危险字符）"
    echo "$URL" | grep -qE '^https?://[a-zA-Z0-9._~:/?#@!$&'"'"'()*+,;=%-]+$' || err "url 格式错（仅 http/https，且不含空白或危险字符）"
    [ ! -d "$(dirname "$SHELLCRASH_PROV")" ] && err "ShellCrash 配置目录不存在"
    # 去重：name 已存在则拒绝
    # R154: 原 grep 行首锚定判据（^NAME[[:space:]]）与列表/删除面口径分裂 —
    # 手编的前导空白行（" subC url"）列表照常显示（awk 字段切分自动吃前导空白）、
    # 删除也认（$1==t 整字段比较），唯独 add 门看不见 → 判"不存在"照加同名新行，
    # 面板出现两条同名订阅，之后一次 del 连坐双删（沙箱真 dispatch 复现）。
    # 收敛为与 crash_sub_del 删除面同源的 awk $1 精确比较：del 会删到的 name
    # 一律视为已存在（ENVIRON 取值同 del 侧，防 -v 反斜杠转义解释；NAME 已过
    # 白名单本无 \，纯为口径一致）。
    [ -f "$SHELLCRASH_PROV" ] && T_NAME="$NAME" awk 'BEGIN { t = ENVIRON["T_NAME"] } $1 == t { f = 1; exit } END { exit f ? 0 : 1 }' "$SHELLCRASH_PROV" && err "name 已存在，请换一个"
    # 追加（R126: 先补尾换行，防手编 cfg 缺尾 \n 时新行拼进旧末行）
    # R164: 追加失败回滚 + 诚实报错 — ENOSPC 下 echo >> 部分写入且原来不看退出
    # 码（真 dispatch 满盘沙箱复现：只落 "newsub" 无 URL 的半截行照回 ok:true；
    # 断在 URL 中段更毒 — 合法形态的错订阅地址，更新时静默拉错源）。失败即
    # dd 截回原长（cfg 一字未动）并 err
    _apw_snap "$SHELLCRASH_PROV"
    _nl_guard "$SHELLCRASH_PROV"
    echo "$NAME $URL" >> "$SHELLCRASH_PROV" || {
        _apw_undo
        err "providers.cfg 写入失败（磁盘满？）— 配置未动，订阅未添加"
    }
    swr_invalidate crash_get.json   # sub_count 变了（前端加完立即重载）
    out_json
    printf '{"ok":true,"name":"%s"}' "$NAME"
    ;;

# 删除订阅（按 name）
crash_sub_del)
    SHELLCRASH_CFG_DIR="$(_crash_dir)/configs"
    SHELLCRASH_PROV="$SHELLCRASH_CFG_DIR/providers.cfg"
    NAME=$(P name)
    [ -z "$NAME" ] && err "缺 name"
    case "$NAME" in *[[:space:]]*|*[[:cntrl:]]*) err "name 格式错" ;; esac
    [ ${#NAME} -le 128 ] || err "name 过长"
    [ ! -f "$SHELLCRASH_PROV" ] && err "providers.cfg 不存在"
    _PVNEW="$SHELLCRASH_CFG_DIR/.providers.new.$$"
    T_NAME="$NAME" awk 'BEGIN { t = ENVIRON["T_NAME"] } $1 != t { print } END { print "#WAN2ADMIN_TMP_EOF" }' \
        "$SHELLCRASH_PROV" > "$_PVNEW" || {
        rm -f "$_PVNEW" 2>/dev/null
        err "providers.cfg 重写失败（读写异常）— 配置未动，订阅未删除"
    }
    tmp_ok "$_PVNEW" || {
        rm -f "$_PVNEW" 2>/dev/null
        err "providers.cfg 写入不完整（磁盘满？）— 配置未动，订阅未删除"
    }
    if cmp -s "$_PVNEW" "$SHELLCRASH_PROV" 2>/dev/null; then
        rm -f "$_PVNEW" 2>/dev/null
    else
        mv "$_PVNEW" "$SHELLCRASH_PROV" || {
            rm -f "$_PVNEW" 2>/dev/null
            err "providers.cfg 落盘失败 — 原配置未动，订阅未删除"
        }
    fi
    swr_invalidate crash_get.json
    out_json
    printf '{"ok":true}'
    ;;

# 触发订阅更新：让 ShellCrash 重新拉取
crash_sub_update)
    SHELLCRASH_DIR=$(_crash_dir)
    [ ! -x "$SHELLCRASH_DIR/task/task.sh" ] && err "task.sh 不存在"
    # 异步，避免 CGI 阻塞（订阅下载可能 30s+）
    # BusyBox 无 nohup（铁律 7）— 之前这行直接 "nohup: not found"，更新从未真正发起
    # CGI 无控制终端，不会收 SIGHUP；重定向三个 fd 后直接 & 即可安全脱离
    # 单飞：服务端 flock 防并发堆积 — 前端 _runningCrashTasks 只护单标签页，
    # 多标签/刷新后连点会叠多个 task.sh 105 同时下载订阅互踩配置文件。
    # 锁与 crash_run_task 的 105 共用同一文件（两个入口跑的是同一个任务）。
    # 后台子壳继承 fd 9 持锁到 task.sh 退出；task.sh 自身 9>&- 关闭继承，
    # 防任务内拉起的常驻进程把锁永久占住。echo 到 fd9 刷新 mtime，
    # 让 cron GC 的"1 天未动才删"判定对运行中的锁永远为假。
    _CRLOCK=/tmp/_crash_task_105.lock
    exec 9>>"$_CRLOCK" 2>/dev/null
    flock -n 9 || err "订阅更新已在进行中，请稍候（可点【查看更新日志】跟进）"
    echo "$$" >&9 2>/dev/null
    # R247: 日志预创建 + 回读门（crash_run_task 同轮同修；R200 token touch 同款）—
    # 后台子壳的 >/tmp/_crash_update.log 在 /tmp inode 耗尽/只读时创建失败，
    # 子壳连 task.sh 都没 exec 就静默死亡（stderr 已被 >/dev/null 吞），端点却
    # 已回 ok:true「已发起后台更新」，【查看更新日志】还补一句「(无日志)」—
    # 三重误导恰发生在 /tmp 满最需要排障时（write fail ≠ ok:true 家族的后台
    # 发起侧漏网；R246 wg_ping_peers 同思想）。父壳先 touch 占位并 [ -f ] 回读
    # （touch 是 applet 非特殊内建，失败不会像 `: >` 那样直接杀死 CGI —
    # R181 判例同语义），成功后子壳对既有文件 O_TRUNC 打开不再需要新 inode，
    # 后台必能落地；失败诚实 err（锁随 CGI 退出自动释放）。健康路径 touch
    # 只刷一次 mtime（微秒后即被子壳截断重写），行为逐字节不变
    touch /tmp/_crash_update.log 2>/dev/null
    [ -f /tmp/_crash_update.log ] || err "更新日志创建失败（/tmp 满或只读？）— 更新未发起，请先释放 /tmp 空间"
    # 尾随 : 防 ash 把单命令子壳尾调用优化成 exec（exec 时 9>&- 生效 → 锁被立即
    # 释放，单飞失效 — 等价测试 10c 实测抓到）；有第二条命令子壳必须真 fork 存活
    ( "$SHELLCRASH_DIR/task/task.sh" 105 9>&- </dev/null >/tmp/_crash_update.log 2>&1; : ) </dev/null >/dev/null 2>&1 &
    out_json
    printf '{"ok":true,"msg":"已发起后台更新，几十秒后生效。可在【日志】里查看","log":"/tmp/_crash_update.log"}'
    ;;

# 查看订阅更新日志（手动 polling）
crash_sub_update_log)
    out_json
    _UPD_RUN=false
    if [ -f /tmp/_crash_task_105.lock ]; then
        ( exec 9>>/tmp/_crash_task_105.lock 2>/dev/null; flock -n 9 ) || _UPD_RUN=true
    fi
    if [ -f /tmp/_crash_update.log ]; then
        L=$(tail -50 /tmp/_crash_update.log 2>/dev/null | jesc)
    else
        L="(无日志，先点【触发订阅更新】)"
    fi
    printf '{"log":"%s","running":%s}' "$L" "$_UPD_RUN"
    ;;

# 修改模式：redir_mod（菜单里"重定向模式"）
crash_mode_set)
    SHELLCRASH_CFG="$(_crash_dir)/configs/ShellCrash.cfg"
    MODE=$(P mode)
    case "$MODE" in
        Redir) MODE="Redir模式" ;;
        Mix)   MODE="混合模式" ;;
        Tproxy) MODE="Tproxy模式" ;;
        Tun)   MODE="Tun模式" ;;
        "纯净模式"|"Redir模式"|"混合模式"|"增强模式"|"Tproxy模式"|"Tun模式") ;;
        *) err "mode 必须是 Redir/Mix/Tproxy/Tun 或 纯净模式/混合模式/增强模式/Tun模式" ;;
    esac
    [ ! -f "$SHELLCRASH_CFG" ] && err "ShellCrash.cfg 不存在"
    _crash_cfg_set "$SHELLCRASH_CFG" "redir_mod" "$MODE" || err "ShellCrash.cfg 写入失败（磁盘满或只读？）— 模式未修改"
    swr_invalidate crash_get.json
    out_json
    printf '{"ok":true,"mode":"%s","note":"重启 ShellCrash 后生效"}' "$(_jesc_inline "$MODE")"
    ;;

# 规则集列表 + 选中
crash_ruleset_list)
    SHELLCRASH_DIR=$(_crash_dir)
    SHELLCRASH_CFG=$SHELLCRASH_DIR/configs/ShellCrash.cfg
    SHELLCRASH_RULES=$SHELLCRASH_DIR/configs/clash_providers.list
    out_json
    # 性能：cfg 取 current（原 awk|tr|head 3 fork）+ printf|jesc（2 fork）+ 规则表
    # 独立 awk（1 fork）→ 两文件并进单 awk 一遍出整个 JSON（6 fork → 1）。
    # 语义保持：current 取首个匹配 key 行的 =右侧首段（-F'=' 的 $2），去单双引号；
    # BusyBox awk 打不开缺失文件会 fatal → 缺失降级 /dev/null 保证永远输出合法 JSON。
    _CFG_F="$SHELLCRASH_CFG";   [ -f "$_CFG_F" ]   || _CFG_F=/dev/null
    _RULES_F="$SHELLCRASH_RULES"; [ -f "$_RULES_F" ] || _RULES_F=/dev/null
    awk '
        BEGIN { ORS=""; cur = ""; curdone = 0; list = ""; n = 0 }
        FILENAME == ARGV[1] {
            if (curdone) next
            split($0, kv, "=")
            if (kv[1] == "provider_temp_singbox" || kv[1] == "provider_temp_clash") {
                cur = kv[2]
                gsub(/['\''"]/, "", cur)
                curdone = 1
            }
            next
        }
        # 规则表格式：<display_name> <file_name>；跳过注释行（与 crash_subs_list
        # 一致 — 旧实现会把 "# xxx yyy" 输出成 bogus 规则集项，选中它必被
        # crash_ruleset_set 的白名单拒绝，属顺带修复的旧缺陷）
        /^[[:space:]]*#/ { next }
        NF >= 2 {
            name = $1; file = $2
            # R105: 先清控制字符（CRLF 手编 list 时 file 尾带 \r → 裸 \r 破 JSON.parse；
            # current 一直有 \r 处理，name/file 漏了）
            gsub(/[\001-\037]/, "", name); gsub(/[\001-\037]/, "", file)
            gsub(/\\/, "\\\\", name); gsub(/"/, "\\\"", name)
            gsub(/\\/, "\\\\", file); gsub(/"/, "\\\"", file)
            # R194: busybox awk ≤1.33 把 `list (…)` 当函数调用（ddns_get 同修）—
            # 首条规则集行即整程死亡、END 不跑 → 空 body，规则集下拉整个挂
            if (n > 0) list = list ","
            list = list "{\"name\":\"" name "\",\"file\":\"" file "\"}"
            n++
        }
        END {
            # R122: current 与 file 同口径剥控制字符（原先 \r\t 走 jesc 转义保留）—
            # CRLF 手编 cfg 时 current 恒带尾 CR，而 file 侧 R105 起剥净，前端
            # `r.file === rs.current` 永不成立 → 下拉框永远显示第一项而非实际
            # 选中的规则集，此时点「应用」会把规则集误切成第一项（沙箱复现）。
            # crash_get 的 clean() 同值本就是剥 \r 口径，两端点从此一致
            gsub(/[\001-\037]/, "", cur)
            gsub(/\\/, "\\\\", cur); gsub(/"/, "\\\"", cur)
            printf "{\"current\":\"%s\",\"rulesets\":[%s]}", cur, list
        }
    ' "$_CFG_F" "$_RULES_F" 2>/dev/null
    ;;

# 设置规则集
crash_ruleset_set)
    SHELLCRASH_DIR=$(_crash_dir)
    SHELLCRASH_CFG=$SHELLCRASH_DIR/configs/ShellCrash.cfg
    SHELLCRASH_RULES=$SHELLCRASH_DIR/configs/clash_providers.list
    FILE=$(P file)
    [ -z "$FILE" ] && err "缺 file"
    _is_cfgfile "$FILE" || err "file 格式错"
    awk -v f="$FILE" '$2 == f { found=1 } END { exit !found }' "$SHELLCRASH_RULES" 2>/dev/null || err "该规则集不在列表里"
    [ ! -f "$SHELLCRASH_CFG" ] && err "ShellCrash.cfg 不存在"
    for key in provider_temp_singbox provider_temp_clash; do
        _crash_cfg_set "$SHELLCRASH_CFG" "$key" "$FILE" || err "配置落盘失败 — ${key} 未修改"
    done
    swr_invalidate crash_get.json
    out_json
    printf '{"ok":true,"file":"%s","note":"重启 ShellCrash 后生效"}' "$FILE"
    ;;

# 版本信息：core + 数据库 + ports + 几个常用 cfg
crash_versions)
    SHELLCRASH_DIR=$(_crash_dir)
    SHELLCRASH_CFG=$SHELLCRASH_DIR/configs/ShellCrash.cfg
    out_json
    # awk 一遍输出所有需要的 key（\001 分隔，顺序固定）
    # R110: 取值从 $2 改 val() — -F'=' 的 $2 在值内含 = 时截断（external_ui_url
    # 带 ?ref= 一类 query 只剩前半截）。crash_get 的 clean() R105 已修同病
    #（注释原话"-F'=' 取 $2 会把含 = 的值截断"），本端点漏网
    # R124: 分隔符 | → \001 + 清洗从拼接后挪进 val() 逐值做 — 手编 cfg 值含 |
    # 时（crashcore=singbox|meta 沙箱复现）15 字段自撞点起全体左移：core_v 显示
    # "meta"、真值逐槽错位、ports.db 直接丢失。逐值清洗后值内不可能再有 \001
    #（控制字符全剥），分隔符恒安全；| 现在作为值的一部分原样保留
    INFO=$(awk -F'=' '
        function val(   i, v) {
            i = index($0, "="); v = i ? substr($0, i + 1) : ""
            gsub(/['\''"]/, "", v)              # 同原 END 剥引号
            gsub(/[\001-\037]/, "", v)          # R105: 控制字符（CRLF 手编 cfg）
            gsub(/\\/, "\\\\", v)               # R119: \ 转义防非法 JSON 转义序列
            return v
        }
        $1=="crashcore"        { core=val() }
        $1=="core_v"           { core_v=val() }
        $1=="cn_mini_v"        { cn_mini=val() }
        $1=="china_ip_list_v"  { cn_ip=val() }
        $1=="china_ipv6_list_v"{ cn_ip6=val() }
        $1=="geosite_v"        { gs=val() }
        $1=="geoip_cn_v"       { gi=val() }
        $1=="geosite_cn_v"     { gsc=val() }
        $1=="mix_port"         { mp=val() }
        $1=="dns_port"         { dp=val() }
        $1=="redir_port"       { rp=val() }
        $1=="tproxy_port"      { tp=val() }
        $1=="db_port"          { db=val() }
        $1=="task_push"        { tk=val() }
        $1=="external_ui_url"  { eui=val() }
        END {
            # 逐值清洗已在 val() 完成（R105 控制字符 / R119 反斜杠 / 引号剥离
            # 全部保留，只是从"拼接后一次 gsub"挪到"逐值 gsub"— \001 分隔符
            # 因此不会被控制字符清洗误删）
            printf "%s\001%s\001%s\001%s\001%s\001%s\001%s\001%s\001%s\001%s\001%s\001%s\001%s\001%s\001%s",
                core, core_v, cn_mini, cn_ip, cn_ip6, gs, gi, gsc, mp, dp, rp, tp, db, tk, eui
        }
    ' "$SHELLCRASH_CFG" 2>/dev/null)
    # 性能：原本 15 个 echo|cut fork = ~45ms → IFS 拆分 0 fork
    oldIFS=$IFS; IFS=$(printf '\001')
    # R124: set -f — 字段拆分后还会做路径名展开，cfg 值 crashcore=* 时 core/core_v
    # 被 CGI cwd 的文件名顶替（沙箱复现出 "core":"bin"）；params_get 同轮同修，
    # crash_cron_add 的 set -f 是既有同款
    set -f; set -- $INFO; set +f
    IFS=$oldIFS
    CRASH_CORE=$1; CRASH_CORE_V=$2; CRASH_CN_MINI=$3; CRASH_CN_IP=$4; CRASH_CN_IP6=$5
    CRASH_GS=$6;   CRASH_GI=$7;     CRASH_GSC=$8;     CRASH_MP=$9;    CRASH_DP=${10}
    CRASH_RP=${11};CRASH_TP=${12};  CRASH_DB=${13};   CRASH_TK=${14}; CRASH_EUI=${15}

    # 自家面板的 cron 也带出来
    # task ID = "task.sh" 后第一个数字（不是 cron 字段的 0/5/30 等）
    # 性能：grep 过滤并进 awk 模式（省 1 fork）；逗号计数改匹配行计数 m（NR 会数全表）
    ALL_CRON_TASKS=$(crontab -l 2>/dev/null | awk 'BEGIN{ORS=""}
        /ShellCrash.*task\.sh/ {
            if (++m > 1) print ","
            tid = "?"
            for (i=1; i<=NF; i++) {
                if ($i ~ /task\.sh$/ && i+1 <= NF && $(i+1) ~ /^[0-9]+$/) { tid = $(i+1); break }
            }
            cron = $1" "$2" "$3" "$4" "$5
            gsub(/\\/, "\\\\", cron); gsub(/"/, "\\\"", cron)
            # R127: cron 字段也剥控制字符 — awk 按空白拆分不会滤掉字段内的
            # \001-\010 等（沙箱复现 "*\00160" 直接产出非法 JSON）
            gsub(/[\001-\037]/, "", cron)
            # 注释 = 第一个 # 之后的内容
            cmt = ""
            for (i=1; i<=NF; i++) {
                if (substr($i,1,1) == "#") {
                    cmt = substr($0, index($0,"#")+1)
                    break
                }
            }
            gsub(/\\/, "\\\\", cmt); gsub(/"/, "\\\"", cmt)
            # 🐛 crontab 注释常含字面 Tab（cron 惯用 Tab 分隔）— 裸控制字符会让
            # 整个 JSON 非法，前端 JSON.parse 抛错、版本页整页打不开
            gsub(/\t/, "\\t", cmt); gsub(/\r/, "\\r", cmt)
            # R127: Tab/CR 之外的裸控制字符（\001-\010\013\014\016-\037）上面
            # 两行覆盖不到，照样打碎 JSON（沙箱复现 "#upd\001ate"）— 与 val()
            # 同款整段剥除（\t \r 已换成转义序列，此处不会误伤）
            gsub(/[\001-\037]/, "", cmt)
            printf "{\"task_id\":\"%s\",\"cron\":\"%s\",\"comment\":\"%s\"}", tid, cron, cmt
        }
    ')

    printf '{"core":"%s","core_v":"%s","db":{"cn_mini":"%s","cn_ip":"%s","cn_ipv6":"%s","geosite":"%s","geoip_cn":"%s","geosite_cn":"%s"},"ports":{"mix":"%s","dns":"%s","redir":"%s","tproxy":"%s","db":"%s"},"task_push":"%s","external_ui_url":"%s","cron_tasks":[%s]}' \
        "${CRASH_CORE:-?}" "${CRASH_CORE_V:-?}" \
        "${CRASH_CN_MINI:-}" "${CRASH_CN_IP:-}" "${CRASH_CN_IP6:-}" "${CRASH_GS:-}" "${CRASH_GI:-}" "${CRASH_GSC:-}" \
        "${CRASH_MP:-}" "${CRASH_DP:-}" "${CRASH_RP:-}" "${CRASH_TP:-}" "${CRASH_DB:-}" \
        "${CRASH_TK:-}" "${CRASH_EUI:-}" "$ALL_CRON_TASKS"
    ;;

# 跑预定义的 ShellCrash 任务（task.list 里的 100-199 范围）
# 安全：白名单 — 不允许 122（重启路由器）走这里，强行要求另外的确认 token
crash_run_task)
    SHELLCRASH_DIR=$(_crash_dir)
    TID=$(P task_id)
    case "$TID" in
        104|105|107|111|112|113|121) ;;  # 订阅 / NTP / 内核 / 脚本 / 数据库 / 防火墙重置
        106) ;;                          # 保存面板配置
        *) err "task_id 不在允许列表（104/105/106/107/111/112/113/121）" ;;
    esac
    [ ! -x "$SHELLCRASH_DIR/task/task.sh" ] && err "task.sh 不存在"
    # 后台异步（这些任务可能跑几十秒）
    # BusyBox 无 nohup（铁律 7）— 之前 "nohup: not found"，任务从未真正执行
    # 单飞：服务端 flock 防同 task 并发堆积（前端 30s Set 只护单标签页，且任务
    # 常跑 >30s — 过期后重点会叠第二个 task.sh，内核/数据库并发下载互踩文件）。
    # 后台子壳继承 fd 9 持锁到 task.sh 退出；task.sh 自身 9>&- 关闭继承，
    # 防任务内拉起的常驻进程（如内核更新后重启 CrashCore）把锁永久占住。
    # echo 到 fd9 刷新 mtime — cron GC 只删 1 天未动的锁，运行中的永远新鲜。
    _CRLOCK=/tmp/_crash_task_${TID}.lock
    exec 9>>"$_CRLOCK" 2>/dev/null
    flock -n 9 || err "任务 $TID 已在运行中，请等它跑完（可点【任务日志】跟进）"
    echo "$$" >&9 2>/dev/null
    LOG=/tmp/_crash_task_${TID}.log
    # R247: 日志预创建 + 回读门（crash_sub_update 同轮同修，详细注释见彼处）—
    # /tmp inode 耗尽/只读时后台子壳 >"$LOG" 创建失败即静默死亡，task 从未
    # 执行却回 ok:true「已发起后台执行」+ 任务日志「(无日志)」。父壳 touch
    # 占位 + [ -f ] 回读，成功后子壳 O_TRUNC 既有文件不需新 inode；失败诚实 err
    touch "$LOG" 2>/dev/null
    [ -f "$LOG" ] || err "任务日志创建失败（/tmp 满或只读？）— 任务未发起，请先释放 /tmp 空间"
    # 尾随 : 防 ash 单命令子壳尾调用优化成 exec（9>&- 随 exec 生效锁被立即释放）
    ( "$SHELLCRASH_DIR/task/task.sh" "$TID" 9>&- </dev/null >"$LOG" 2>&1; : ) </dev/null >/dev/null 2>&1 &
    out_json
    printf '{"ok":true,"task_id":"%s","log":"%s","msg":"已发起后台执行，可点【日志】查看"}' "$TID" "$LOG"
    ;;

# 看 task 日志
crash_task_log)
    TID=$(P task_id)
    case "$TID" in
        104|105|106|107|111|112|113|121) ;;
        *) err "task_id 非法" ;;
    esac
    out_json
    _TRUN=false
    if [ -f "/tmp/_crash_task_${TID}.lock" ]; then
        ( exec 9>>"/tmp/_crash_task_${TID}.lock" 2>/dev/null; flock -n 9 ) || _TRUN=true
    fi
    LOG=/tmp/_crash_task_${TID}.log
    if [ -f "$LOG" ]; then
        L=$(tail -50 "$LOG" 2>/dev/null | jesc)
    else
        L="(无日志)"
    fi
    printf '{"log":"%s","running":%s}' "$L" "$_TRUN"
    ;;

# 添加 cron 定时任务（task ID + cron 表达式）
crash_cron_add)
    TID=$(P task_id)
    CRON=$(P cron)
    DESC=$(P desc)
    case "$TID" in
        104|105|107|111|112|113) ;;
        *) err "task_id 不允许（仅 104/105/107/111/112/113）" ;;
    esac
    # cron 严格校验：5 字段
    _has_nl "$CRON" && err "cron 格式错（如 0 6 * * *）"
    echo "$CRON" | grep -qE '^[0-9*/,-]{1,20}[[:space:]]+[0-9*/,-]{1,20}[[:space:]]+[0-9*/,-]{1,20}[[:space:]]+[0-9*/,-]{1,20}[[:space:]]+[0-9*/,-]{1,20}$' || err "cron 格式错（如 0 6 * * *）"
    # R113 确定性 bug：字段间多空格/tab（校验正则 [[:space:]]+ 放行）绕过下方防重
    # 检查 — 防重把已有行按 awk 分词规范化成单空格再与原始输入比较，"30 4  * * *"
    # 与已存 "30 4 * * *" 永不相等 → 同一任务被调度两次（task 104 = 双重重启）。
    # 字段拆分归一化（set -f 防 * 被 glob 展开，0 fork），存储/防重/列表三方从此同形
    set -f; set -- $CRON; set +f; CRON="$1 $2 $3 $4 $5"
    # R142: 值域校验 — 旧检查只查字符集，越界字段在 busybox crond 里按取模
    # 回绕 + failsafe 填满整数组（源码级实证，见 _cron_field 注释）：分钟 70 =
    # 该小时内每分钟执行、dow 7 = 每天执行，task 104（更新订阅+重启内核）
    # 写错一位即变成连环重启。err 在写 crontab 之前 = 拒绝路径零写
    _cron_field "$1" 0 59 || err "cron 分钟字段非法（0-59；busybox 越界会回绕成每分钟执行）"
    _cron_field "$2" 0 23 || err "cron 小时字段非法（0-23）"
    _cron_field "$3" 1 31 || err "cron 日字段非法（1-31）"
    _cron_field "$4" 1 12 || err "cron 月字段非法（1-12）"
    _cron_field "$5" 0 6  || err "cron 周字段非法（0-6；busybox 不支持 7 作周日，请用 0）"
    # R198: 前导零归一化（校验全过后、任何写/比对之前）— busybox crond 按
    # strtol(base=10) 读数字（真机代 1.36 crond 活体实证：`28` 与 `028` 同分钟
    # 双双执行），"05 6 * * *" 与 "5 6 * * *" 是同一调度；而下方防重是字符串
    # 等值比较，前导零形态一路放行成第二行 — task 104（更新订阅+重启内核）
    # 变成同一分钟并发两个 task.sh：双重内核重启 + 下载互踩（cron 直启的
    # task.sh 不经 crash_run_task 的单飞锁，毫无并发保护；R113 多空格绕过
    # 同族）。各字段剥冗余前导零后重建 CRON，存储/防重/列表三方同形；
    # 防重 awk 侧对表内既有行同步 zn() 归一化 — 手编/旧版 "05" 形态行照样命中
    _cron_zn "$1"; _CZ1=$_CZN
    _cron_zn "$2"; _CZ2=$_CZN
    _cron_zn "$3"; _CZ3=$_CZN
    _cron_zn "$4"; _CZ4=$_CZN
    _cron_zn "$5"; _CZ5=$_CZN
    CRON="$_CZ1 $_CZ2 $_CZ3 $_CZ4 $_CZ5"
    # desc 严格 — 不含 % (cron 元字符) / 控制字符 / 反斜杠
    [ -n "$DESC" ] && ! _charset_len "$DESC" 'a-zA-Z0-9_ (),.:-' 1 80 && err "desc 仅允许英数 / 空格 / (),.:-（≤80）"
    DESC=$(printf '%s' "$DESC" | tr -d '\n\r%\\' | cut -c1-80)
    [ -z "$DESC" ] && DESC="task $TID"
    SHELLCRASH_DIR=$(_crash_dir)
    LINE="$CRON $SHELLCRASH_DIR/task/task.sh $TID #$DESC"
    # 并发安全：flock 串行化 crontab 读改写；并把读到的快照写到临时文件再 cat 给 crontab -
    LOCK=/tmp/wan2admin_crontab.lock
    flock -w 5 "$LOCK" sh -c '
        set -e
        SNAP=$(mktemp /tmp/.cron.snap.XXXXXX) || exit 2
        # R190: crontab -l 重定向在 /tmp（tmpfs）满时半截/空写，|| : 连退出码
        # 一并吞掉 — 防重基底残缺（同 cron 同 task 防线被穿）+ 残表带着新行经
        # cat→cmp→mv 装回真身（截断点之后的用户任务蒸发还回 ok:true）。改 cat
        # 直读真身：busybox cat 用 full_write 检错，失败诚实 exit 5 原表零触碰；
        # 文件缺席 = 空基底（与原 crontab -l 无表失败同义）。追加步的内建 echo
        # 直写无 stdio 缓冲，ENOSPC 即时返非零由 set -e 兜住 — 原有防线不动
        if [ -f /etc/crontabs/root ]; then
            cat /etc/crontabs/root > "$SNAP" 2>/dev/null || { rm -f "$SNAP"; exit 5; }
        fi
        # 防重
        # R114b: 原 index(\$0, \"task.sh \"tid\" \") 是"单空格 + 尾随空格"精确串匹配 —
        # tab 分隔或 id 后无内容的已有行（手编 crontab / 其他工具写入）查不到，
        # 同 cron 同 task 会被添加第二份（task 104 = 双重重启）。而列表端点
        # （crash_versions）是 awk 字段取 id 对布局不敏感 — 三方判定必须同源。
        # 改为字段法：task.sh 后一个字段即 id（沙箱真实 dispatch 复现 tab/裸 id 两形）
        # R198: 表内行的 5 字段过 zn()（逐数字 token 剥前导零）再比 — crond 按
        # strtol(base=10) 读数，"05" 形态（手编/旧版添加）与规范形是同一调度，
        # 原样比对会放行重复行（同分钟并发 task.sh）。输入侧 CRON 已在 dispatch
        # 处归一化，cn=zn(cron) 双保险（直连 API 语义一致）
        if awk -v cron="'"$CRON"'" -v tid="'"$TID"'" "
            function zn(s,  zo, zi, zc, zt) {
                zo = \"\"; zt = \"\"
                for (zi = 1; zi <= length(s); zi++) {
                    zc = substr(s, zi, 1)
                    if (zc >= \"0\" && zc <= \"9\") { zt = zt zc; continue }
                    if (zt != \"\") { sub(/^0+/, \"\", zt); if (zt == \"\") zt = \"0\"; zo = zo zt; zt = \"\" }
                    zo = zo zc
                }
                if (zt != \"\") { sub(/^0+/, \"\", zt); if (zt == \"\") zt = \"0\"; zo = zo zt }
                return zo
            }
            BEGIN { cn = zn(cron) }
            { c5 = zn(\$1) \" \" zn(\$2) \" \" zn(\$3) \" \" zn(\$4) \" \" zn(\$5)
              t=\"\"
              for (i=6; i<NF; i++) if (\$i ~ /task\.sh\$/) { t=\$(i+1); break }
              if (c5 == cn && t == tid) found=1 }
            END { exit !found }
        " "$SNAP"; then
            rm -f "$SNAP"
            echo DUPE >&2
            exit 3
        fi
        # R126: 手编 crontab 缺尾换行时 crontab -l 快照同样缺 — 直接 >> 会把新任务
        # 拼进旧末行（内联 _nl_guard：sh -c 子壳看不到父壳函数；|| : 兜 set -e）
        [ -s "$SNAP" ] && [ -n "$(tail -c 1 "$SNAP")" ] && echo >> "$SNAP" || :
        echo "'"$LINE"'" >> "$SNAP"
        # R164: crontab "$SNAP" → /tmp 真值 + cat 同目录 tmp + cmp 验完整 + mv —
        # busybox crontab FILE 在满盘下 O_TRUNC 直写：/etc/crontabs/root（闪存
        # 真身）被清成 0 字节且 exit 0（官方 busybox 沙箱实测），用户全部定时
        # 任务 + 面板看门狗一次蒸发还回 ok:true。SNAP 在 /tmp（RAM）恒完整，
        # cat 到同目录 tmp 后 cmp 逐字节比对（部分写/静默短写都逮住），任一步
        # 失败原表零触碰 exit 5。装载通知交给下方既有无条件 cron restart
        # （原 crontab 命令的 cron.update 通知等价被其覆盖）
        _T=/etc/crontabs/.root.new.$$
        cat "$SNAP" > "$_T" 2>/dev/null || { rm -f "$SNAP" "$_T"; exit 5; }
        cmp -s "$SNAP" "$_T" || { rm -f "$SNAP" "$_T"; exit 5; }
        chmod 600 "$_T" 2>/dev/null || :
        mv "$_T" /etc/crontabs/root || { rm -f "$SNAP" "$_T"; exit 5; }
        rm -f "$SNAP"
    '
    case "$?" in
        0) ;;
        3) err "同 cron 同 task 已存在" ;;
        5) err "crontab 写入失败（磁盘满？）— 原表未动，任务未添加" ;;
        *) err "crontab 操作失败" ;;
    esac
    /etc/init.d/cron restart >/dev/null 2>&1 &
    out_json
    printf '{"ok":true,"line":"%s"}' "$(echo "$LINE" | jesc)"
    ;;

# 删除 cron（按 task_id + cron 表达式精确匹配）
crash_cron_del)
    TID=$(P task_id)
    CRON=$(P cron)
    # 收紧白名单（防御深度，原本只 3-digit 没限）
    case "$TID" in
        104|105|106|107|111|112|113|121) ;;
        *) err "task_id 不允许（仅 104/105/106/107/111/112/113/121）" ;;
    esac
    _has_nl "$CRON" && err "cron 格式错"
    echo "$CRON" | grep -qE '^[0-9*/,-]{1,20}[[:space:]]+[0-9*/,-]{1,20}[[:space:]]+[0-9*/,-]{1,20}[[:space:]]+[0-9*/,-]{1,20}[[:space:]]+[0-9*/,-]{1,20}$' || err "cron 格式错"
    # R113: 与 add 同款空白归一化 — 删除比较的是 awk 规范化后的 c5，直连 API 传
    # 多空格形式会静默漏删（返回 ok:true 但行还在）
    set -f; set -- $CRON; set +f; CRON="$1 $2 $3 $4 $5"
    LOCK=/tmp/wan2admin_crontab.lock
    flock -w 5 "$LOCK" sh -c '
        set -e
        SNAP=$(mktemp /tmp/.cron.snap.XXXXXX) || exit 2
        ORIG=$(mktemp /tmp/.cron.snap.XXXXXX) || { rm -f "$SNAP"; exit 2; }
        # R190: crontab -l 重定向在 /tmp（tmpfs）满时半截/空写，|| : 连退出码
        # 一并吞掉 — 过滤基底残缺 = 残表经 cat→cmp→mv 装回真身（截断点之后
        # 的用户任务蒸发还回 ok:true）。改 cat 直读真身：busybox cat 用
        # full_write 检错，失败诚实 exit 5 原表零触碰；文件缺席 = 空基底
        # （与原 crontab -l 无表失败同义，走下方 cmp 幂等 exit 4）
        if [ -f /etc/crontabs/root ]; then
            cat /etc/crontabs/root > "$ORIG" 2>/dev/null || { rm -f "$SNAP" "$ORIG"; exit 5; }
        fi
        # R114b: 同 add 防重 — index 的"task.sh <tid> "单空格尾随空格串匹配对 tab
        # 分隔/裸 id 行永不命中 → 删除回 ok:true 但行还在（列表却显示它 — 字段法
        # 取 id 对布局不敏感，删除按钮点了没反应且无报错）。改同款字段法匹配
        # R198: 双侧 zn()（逐数字 token 剥前导零）— crond 按 strtol(base=10)
        # 读数，"05" 形态（手编/旧版添加）与规范形是同一调度：列表原样展示
        # "05 6 * * *"、面板回传原串仍精确命中（双侧归一后相等）；add 侧修后
        # 新行恒规范形，直连 API 传等价形态也不再静默漏删。等价重复行（修前
        # 添加的双形态）一次全清 — 本就是同一调度
        awk -v cron="'"$CRON"'" -v tid="'"$TID"'" "
            function zn(s,  zo, zi, zc, zt) {
                zo = \"\"; zt = \"\"
                for (zi = 1; zi <= length(s); zi++) {
                    zc = substr(s, zi, 1)
                    if (zc >= \"0\" && zc <= \"9\") { zt = zt zc; continue }
                    if (zt != \"\") { sub(/^0+/, \"\", zt); if (zt == \"\") zt = \"0\"; zo = zo zt; zt = \"\" }
                    zo = zo zc
                }
                if (zt != \"\") { sub(/^0+/, \"\", zt); if (zt == \"\") zt = \"0\"; zo = zo zt }
                return zo
            }
            BEGIN { cn = zn(cron) }
            { c5 = zn(\$1) \" \" zn(\$2) \" \" zn(\$3) \" \" zn(\$4) \" \" zn(\$5)
              t=\"\"
              for (i=6; i<NF; i++) if (\$i ~ /task\.sh\$/) { t=\$(i+1); break }
              if (c5 == cn && t == tid) next
              print }
            END { print \"#WAN2ADMIN_TMP_EOF\" }
        " "$ORIG" > "$SNAP"
        # R190: 哨兵验 SNAP 完整（inline tmp_ok — sh -c 子壳看不到父壳函数）:
        # /tmp 满时 busybox awk 对 ENOSPC exit 0 写出空/半截 SNAP（R163 形态），
        # 空 SNAP 会以「有变更」姿态穿过下方 cmp 门被装上真身 = 整表蒸发还回
        # ok:true。尾行完整落盘 ⟹ 前文全部落盘，验完 dd 原地截掉（缩短零耗空间）
        _SNSZ=$(wc -c < "$SNAP" 2>/dev/null) || { rm -f "$SNAP" "$ORIG"; exit 5; }
        case "$_SNSZ" in ""|*[!0-9]*) rm -f "$SNAP" "$ORIG"; exit 5 ;; esac
        if [ "$_SNSZ" -eq 19 ]; then
            [ "$(cat "$SNAP" 2>/dev/null)" = "#WAN2ADMIN_TMP_EOF" ] || { rm -f "$SNAP" "$ORIG"; exit 5; }
        elif [ "$_SNSZ" -gt 19 ]; then
            [ "$(tail -c 20 "$SNAP" 2>/dev/null)" = "$(printf "\n%s" "#WAN2ADMIN_TMP_EOF")" ] || { rm -f "$SNAP" "$ORIG"; exit 5; }
        else
            rm -f "$SNAP" "$ORIG"; exit 5
        fi
        dd if=/dev/null of="$SNAP" bs=1 seek=$((_SNSZ - 19)) 2>/dev/null || { rm -f "$SNAP" "$ORIG"; exit 5; }
        # R134: cmp 零变更门（R130 十站点家族漏网）— 目标行本不在表里（双击删 /
        # 列表陈旧）时过滤输出字节全等，原来照样 crontab 重装整表（真机
        # /etc/crontabs/root 闪存整文件重写）+ 无条件 cron restart（沙箱真
        # dispatch 复现）。exit 4 = 幂等零变更：零写零 restart 直接 ok（删除类
        # 幂等语义，同 R130 devices_del_known/crash_sub_del cmp 门口径）
        if cmp -s "$SNAP" "$ORIG"; then rm -f "$SNAP" "$ORIG"; exit 4; fi
        # 校验非空（空表也算正常 — 用户删了最后一条）
        # R164: crontab "$SNAP" → cat + cmp + mv 直装（add 同轮同修）— busybox
        # crontab FILE 满盘下 O_TRUNC 直写把闪存真身清成 0 字节且 exit 0，
        # 「删一条」变成「全表蒸发」还回 ok:true。cmp 验完整后 mv，失败原表
        # 零触碰 exit 5；装载通知交给下方既有 cron restart
        _T=/etc/crontabs/.root.new.$$
        cat "$SNAP" > "$_T" 2>/dev/null || { rm -f "$SNAP" "$ORIG" "$_T"; exit 5; }
        cmp -s "$SNAP" "$_T" || { rm -f "$SNAP" "$ORIG" "$_T"; exit 5; }
        chmod 600 "$_T" 2>/dev/null || :
        mv "$_T" /etc/crontabs/root || { rm -f "$SNAP" "$ORIG" "$_T"; exit 5; }
        rm -f "$SNAP" "$ORIG"
    '
    case "$?" in
        0) /etc/init.d/cron restart >/dev/null 2>&1 & ;;
        4) ;;
        5) err "crontab 写入失败（磁盘满？）— 原表未动，任务未删除" ;;
        *) err "crontab 操作失败" ;;
    esac
    out_json
    printf '{"ok":true}'
    ;;

# 直接读 ShellCrash 自带 API（默认 9999）的实时连接数 / 节点 — 走本地不消耗带宽
# 仅 GET 转发 + 限定路径
crash_proxy_get)
    SHELLCRASH_CFG="$(_crash_dir)/configs/ShellCrash.cfg"
    PATH_=$(P path)
    # 严格白名单：仅允许 /proxies /traffic /memory /version /connections /providers/proxies
    case "$PATH_" in
        /proxies|/traffic|/memory|/version|/connections|/providers/proxies) ;;
        *) err "path 不在白名单" ;;
    esac
    # 取 ShellCrash 的 db_port（默认 9999）— 复用 _crash_db_port（同款严格清洗 + 白名单，
    # 之前这里是手抄副本，多花 2 fork 还要双处维护）
    PORT=$(_crash_db_port)
    [ "$PORT" = "0" ] && err "db_port 格式/范围错"
    # ShellCrash 的 /memory /traffic /connections 是 SSE 流（首帧后会持续推）
    # → 流式路径用 max-time 2 抓首帧；非流式（/proxies /version /providers/proxies）完整输出
    out_json
    case "$PATH_" in
        /memory|/traffic|/connections)
            # SSE: 抓首行就退（防 curl 挂住等流）
            # R298: _crash_capi 带上 external-controller secret（设了 secret 后裸调恒 401）
            _crash_capi 2 "http://127.0.0.1:${PORT}${PATH_}" | awk 'NR==1 { print; exit }'
            ;;
        *)
            # 非流式：完整 JSON body（/proxies 可能 50KB+，但前端 JSON.parse 比后端 awk 解析快 100×）
            _crash_capi 5 "http://127.0.0.1:${PORT}${PATH_}"
            ;;
    esac
    ;;

# crash_proxies_list 删了 — 之前用 awk O(N²) 在 BusyBox 上跑 50KB JSON 要 20s+ 卡死前端
# 现在前端直接 api('crash_proxy_get', {path:'/proxies'}) + JS JSON.parse（~5ms）

# 切换 Selector group 的当前节点
crash_proxy_select)
    GROUP=$(P group)
    NODE=$(P node)
    [ -z "$GROUP" ] || [ -z "$NODE" ] && err "缺 group 或 node"
    # 严格校验：clash node 名通常含中文 / 数字 / -_ / . / @ / [] / 空格
    # 防 curl URL 注入 + CRLF：不允许控制字符 / " ' \ < >
    # （修复：原 grep -qE '[\r\n...]' 把 \r\n 当字面 r/n — 误拒正常名字且漏真 CRLF）
    _node_clean "$GROUP" || err "group 含非法字符"
    _node_clean "$NODE"  || err "node 含非法字符"
    # 长度上限防爆
    [ "${#GROUP}" -gt 64 ] && err "group 名过长"
    [ "${#NODE}"  -gt 64 ] && err "node 名过长"
    PORT=$(_crash_db_port)
    [ "$PORT" = "0" ] && err "db_port 异常"
    # URL-encode group（mihomo URL path 接受 percent-encoded UTF-8）
    GROUP_ENC=$(_url_enc "$GROUP")
    out_json
    # PUT /proxies/<GroupURLEnc>  body={"name":"<node>"}
    # 用 jesc 防 NODE 名含 " 破 JSON
    # R298: _crash_capi 带上 external-controller secret（设了 secret 后裸调恒 401）
    NODE_ESC=$(printf '%s' "$NODE" | jesc)
    RESP=$(_crash_capi 5 -o /dev/null -w '%{http_code}' \
        -X PUT "http://127.0.0.1:${PORT}/proxies/${GROUP_ENC}" \
        -H 'Content-Type: application/json' \
        --data "{\"name\":\"${NODE_ESC}\"}")
    case "$RESP" in
        204|200) printf '{"ok":true,"group":"%s","node":"%s"}' "$(printf '%s' "$GROUP" | jesc)" "$NODE_ESC" ;;
        404)     err "group 或 node 不存在" ;;
        401)     err "Clash API 鉴权失败 — cfg 的 secret 与运行中核心不一致？重启内核后重试" ;;
        *)       err "切换失败 HTTP ${RESP:-0}" ;;
    esac
    ;;

# 单节点测速（Clash API: GET /proxies/<name>/delay?timeout=3000&url=http://...）
crash_proxy_delay)
    NODE=$(P node)
    [ -z "$NODE" ] && err "缺 node"
    _node_clean "$NODE" || err "node 含非法字符"
    [ "${#NODE}" -gt 64 ] && err "node 名过长"
    PORT=$(_crash_db_port)
    [ "$PORT" = "0" ] && err "db_port 异常"
    # URL-encode node 名（共用 helper）
    NODE_ENC=$(_url_enc "$NODE")
    # 测速 URL 用固定 generate_204（Google 镜像 / Cloudflare）— 不允许用户传任意 URL（SSRF 防御）
    TEST_URL='http://www.gstatic.com/generate_204'
    out_json
    # R298: _crash_capi 带上 external-controller secret（设了 secret 后裸调恒 401）
    RAW=$(_crash_capi 8 "http://127.0.0.1:${PORT}/proxies/${NODE_ENC}/delay?timeout=5000&url=${TEST_URL}")
    [ -z "$RAW" ] && err "API 不可达"
    # 响应 200: {"delay": 123}; 错误: {"message": "..."}
    # 性能：delay 路径 grep|grep|head（3 fork）→ 1 awk；错误路径
    # grep|head|sed|cut|jesc（5 fork）并入同一 awk（截 100 字符 + JSON 转义）
    PARSED=$(printf '%s' "$RAW" | awk '
        !hit && match($0, /"delay":[ ]*[0-9]+/) {
            v = substr($0, RSTART, RLENGTH); sub(/.*:[ ]*/, "", v)
            print "D" v; hit = 1; exit
        }
        !m && match($0, /"message":"[^"]*"/) {
            m = substr($0, RSTART + 11, RLENGTH - 12)
        }
        END {
            if (!hit) {
                m = substr(m, 1, 100)
                gsub(/\\/, "\\\\", m); gsub(/"/, "\\\"", m)
                gsub(/\r/, "\\r", m); gsub(/\t/, "\\t", m)
                print "M" m
            }
        }')
    case "$PARSED" in
        D*) printf '{"ok":true,"node":"%s","delay_ms":%s}' "$(printf '%s' "$NODE" | jesc)" "${PARSED#D}" ;;
        *)  MSG=${PARSED#M}
            printf '{"ok":false,"node":"%s","error":"%s"}' "$(printf '%s' "$NODE" | jesc)" "${MSG:-超时/不可达}" ;;
    esac
    ;;

# 显示原 cfg（脱敏：把 mi_autoSSH_pwd 和 token 隐藏）
crash_view_cfg)
    SHELLCRASH_CFG="$(_crash_dir)/configs/ShellCrash.cfg"
    out_json
    REVEAL=$(P reveal)
    if [ "$REVEAL" = "YES_SHOW_SECRETS" ]; then
        C=$(cat "$SHELLCRASH_CFG" 2>/dev/null | jesc)
    else
        # 安全：默认隐藏 mi_autoSSH_pwd（admin 密码！）和 url token
        # R149: 行首容忍空白（wg_view_conf 同轮同修的缩进异形家族）— cfg 是被
        # ShellCrash 各脚本 source 的 shell 赋值文件，"  mi_autoSSH_pwd=X" 缩进形
        # 照常生效（ash 实测），原 ^ 锚定脱敏却原样透出密码
        # R297: secret / authentication / push_* 漏遮（R296 ddns webhook 未列
        # 字段同族）— ShellCrash 源码 setconfig 落进本 cfg 的凭据远不止两个：
        # secret= 是 clash/singbox external-controller 面板密钥（2_settings.sh
        # setconfig secret），authentication='user:pass' 是 mixed-port
        # HTTP/Socks 账密，push_TG= 直存 Telegram bot token 本体
        # （bot_tg_bind.sh push_TG="$TOKEN"），push_PP/push_Po(_key)/
        # push_Deer(_url)/push_bark/push_ChatTOKEN/push_Gotify 等推送凭据
        # key 多在 URL path 或大写 TOKEN 键里 — 既有小写 query 形 token=
        # 规则一条都拦不住，"redacted":true 响应全部原样出境。cfg 是 shell
        # 单行赋值（setconfig 用行式 sed 写入），无 YAML 块标量续行问题，
        # 键行 sed 即全覆盖；chat_ID 不遮（面板自身 tg_config_get 同口径
        # 明示 chat_id，单独无价值）
        C=$(sed -E -e "s/^([[:space:]]*mi_autoSSH_pwd=).*/\1[REDACTED]/" \
                   -e "s/^([[:space:]]*secret=).*/\1[REDACTED]/" \
                   -e "s/^([[:space:]]*authentication=).*/\1[REDACTED]/" \
                   -e "s/^([[:space:]]*push_[A-Za-z0-9_]*=).*/\1[REDACTED]/" \
                   -e "s|(token=)[^&'\"\\\\ ]+|\1[REDACTED]|g" \
                   "$SHELLCRASH_CFG" 2>/dev/null | jesc)
    fi
    printf '{"conf":"%s","redacted":%s}' "$C" "$([ "$REVEAL" = "YES_SHOW_SECRETS" ] && echo false || echo true)"
    ;;

# 一键安装 ShellCrash（纯网页端驱动，无需进 SSH 菜单）
crash_install)
    SRC=$(P source)
    DIR=$(P install_dir)
    RTYPE=$(P release_type)
    case "$SRC" in
        jsdelivr|"") BASE_URL="https://testingcf.jsdelivr.net/gh/juewuy/ShellCrash" ;;
        ghproxy)     BASE_URL="https://gh-proxy.com/https://raw.githubusercontent.com/juewuy/ShellCrash" ;;
        github)      BASE_URL="https://raw.githubusercontent.com/juewuy/ShellCrash" ;;
        *) err "source 必须是 jsdelivr / ghproxy / github" ;;
    esac
    case "$RTYPE" in
        master|"") RTYPE="master" ;;
        stable|dev) ;;
        *) err "release_type 必须是 master / stable / dev" ;;
    esac
    if [ -z "$DIR" ]; then
        [ -d /data/other_vol ] && DIR="/data/other_vol/ShellCrash" || DIR="/data/ShellCrash"
    fi
    case "$DIR" in
        /data/other_vol/ShellCrash|/data/ShellCrash) ;;
        *) err "install_dir 仅允许 /data/other_vol/ShellCrash 或 /data/ShellCrash" ;;
    esac
    mkdir -p "$(dirname "$DIR")" 2>/dev/null || err "无法创建父目录"
    [ -w "$(dirname "$DIR")" ] || err "目标分区不可写: $(dirname "$DIR")"

    exec 9>>/tmp/_crash_install.lock 2>/dev/null
    flock -n 9 || err "ShellCrash 正在安装中，请等待完成"
    echo "$$" >&9 2>/dev/null
    touch /tmp/_crash_install.log 2>/dev/null
    [ -f /tmp/_crash_install.log ] || err "无法创建安装日志（/tmp 满？）"

    URL_FULL="${BASE_URL}"
    case "$SRC" in
        jsdelivr|"") URL_FULL="${BASE_URL}@${RTYPE}" ;;
        *)           URL_FULL="${BASE_URL}/${RTYPE}" ;;
    esac
    (
        set -e
        exec 9>&-
        echo "[1/4] 下载 ShellCrash (${URL_FULL})..."
        rm -f /tmp/ShellCrash.tar.gz
        if command -v curl >/dev/null 2>&1; then
            curl -fsSL --connect-timeout 10 --max-time 60 -o /tmp/ShellCrash.tar.gz "${URL_FULL}/ShellCrash.tar.gz"
            VER_TXT=$(curl -fsSL --connect-timeout 5 --max-time 15 "${URL_FULL}/version" 2>/dev/null || true)
        else
            wget -q -T 30 -O /tmp/ShellCrash.tar.gz "${URL_FULL}/ShellCrash.tar.gz"
            VER_TXT=$(wget -q -T 10 -O - "${URL_FULL}/version" 2>/dev/null || true)
        fi
        echo "[2/4] 解压到 ${DIR}..."
        mkdir -p "$DIR"
        tar -zxf /tmp/ShellCrash.tar.gz -C "$DIR" || tar -zxf /tmp/ShellCrash.tar.gz --no-same-owner -C "$DIR"
        [ -s "$DIR/init.sh" ] || { echo "ERROR: 解压后缺少 init.sh"; exit 1; }
        echo "[3/4] 非交互初始化..."
        export CRASHDIR="$DIR"
        my_alias="crash"
        url="$URL_FULL"
        release_type="$RTYPE"
        language="chs"
        version="${VER_TXT:-unknown}"
        . "$DIR/init.sh"
        CFG="$DIR/configs/ShellCrash.cfg"
        for kv in "crashcore=meta" "redir_mod=混合模式" "dns_mod=mix" "db_port=9999" "mix_port=7890" "redir_port=7892" "dns_port=1053" "userguide=1"; do
            k=${kv%%=*}
            grep -q "^${k}=" "$CFG" 2>/dev/null || echo "$kv" >> "$CFG"
        done
        rm -f /tmp/ShellCrash.tar.gz
        echo "[4/4] 拉取默认 Meta 内核 (task 111)..."
        if [ -x "$DIR/task/task.sh" ]; then
            "$DIR/task/task.sh" 111 || echo "提示: 内核拉取未完成，安装后可在【更新与定时】点【更新内核】"
        fi
        echo "✅ ShellCrash 安装完成！目录: $DIR"
    ) </dev/null >/tmp/_crash_install.log 2>&1 &
    swr_invalidate crash_get.json
    swr_invalidate dashboard.json
    out_json
    printf '{"ok":true,"install_dir":"%s","msg":"已开始后台安装 ShellCrash"}' "$DIR"
    ;;

crash_install_log)
    out_json
    _IRUN=false
    if [ -f /tmp/_crash_install.lock ]; then
        ( exec 9>>/tmp/_crash_install.lock 2>/dev/null; flock -n 9 ) || _IRUN=true
    fi
    if [ -f /tmp/_crash_install.log ]; then
        L=$(tail -80 /tmp/_crash_install.log 2>/dev/null | jesc)
    else
        L="(暂无安装日志)"
    fi
    printf '{"log":"%s","running":%s}' "$L" "$_IRUN"
    ;;

crash_uninstall)
    CONFIRM=$(P confirm)
    [ "$CONFIRM" = "YES_UNINSTALL_CRASH" ] || err "缺少确认 token"
    SHELLCRASH_DIR=$(_crash_dir)
    case "$SHELLCRASH_DIR" in
        /data/other_vol/ShellCrash|/data/ShellCrash|/etc/ShellCrash|/usr/share/ShellCrash) ;;
        *) err "拒绝卸载未知路径: $SHELLCRASH_DIR" ;;
    esac
    [ -x "$SHELLCRASH_DIR/start.sh" ] && "$SHELLCRASH_DIR/start.sh" stop >/dev/null 2>&1 || true
    if uci -q get firewall.ShellCrash.path >/dev/null 2>&1; then
        uci delete firewall.ShellCrash 2>/dev/null || true
        uci commit firewall >/dev/null 2>&1 || true
    fi
    rm -f /data/shellcrash_init.sh /etc/init.d/shellcrash 2>/dev/null || true
    if [ -f /etc/profile ] && grep -q "CRASHDIR=" /etc/profile 2>/dev/null; then
        awk '!/CRASHDIR=|alias crash=/' /etc/profile > /tmp/.profile.sc.$$ 2>/dev/null && \
            [ -s /tmp/.profile.sc.$$ ] && mv /tmp/.profile.sc.$$ /etc/profile || rm -f /tmp/.profile.sc.$$
    fi
    rm -rf "$SHELLCRASH_DIR"
    swr_invalidate crash_get.json
    swr_invalidate dashboard.json
    out_json
    printf '{"ok":true,"msg":"ShellCrash 已停止并卸载"}'
    ;;

# 全面设置 ShellCrash 防火墙、DNS、端口、内核与认证参数
crash_fw_set)
    SHELLCRASH_DIR=$(_crash_dir)
    SHELLCRASH_CFG=$SHELLCRASH_DIR/configs/ShellCrash.cfg
    [ -f "$SHELLCRASH_CFG" ] || err "ShellCrash.cfg 不存在"

    _FW_UPDATES=""
    _fw_add() { _FW_UPDATES="${_FW_UPDATES}${_FW_UPDATES:+|}$1=$2"; }

    V=$(P redir_mod)
    if [ -n "$V" ]; then
        case "$V" in
            Redir) V="Redir模式" ;; Mix) V="混合模式" ;; Tproxy) V="Tproxy模式" ;; Tun) V="Tun模式" ;;
            "纯净模式"|"Redir模式"|"混合模式"|"增强模式"|"Tproxy模式"|"Tun模式") ;;
            *) err "redir_mod 非法" ;;
        esac
        _fw_add redir_mod "$V"
    fi

    V=$(P dns_mod)
    if [ -n "$V" ]; then
        case "$V" in redir_host|fake-ip|mix|route) ;; *) err "dns_mod 必须是 redir_host/fake-ip/mix/route" ;; esac
        _fw_add dns_mod "$V"
    fi

    for _bk in ipv6_redir cn_ip_route quic_rj common_ports skip_cert; do
        V=$(P "$_bk")
        if [ -n "$V" ]; then
            case "$V" in ON|OFF|已开启|未开启) ;; *) err "$_bk 必须是 ON 或 OFF" ;; esac
            _fw_add "$_bk" "$V"
        fi
    done

    V=$(P macfilter_type)
    if [ -n "$V" ]; then
        case "$V" in "黑名单"|"白名单") ;; *) err "macfilter_type 必须是 黑名单 或 白名单" ;; esac
        _fw_add macfilter_type "$V"
    fi

    V=$(P crashcore)
    if [ -n "$V" ]; then
        case "$V" in meta|mihomo|singbox|singboxr|clash|clashpre) ;; *) err "crashcore 不受支持" ;; esac
        _fw_add crashcore "$V"
    fi

    V=$(P release_type)
    if [ -n "$V" ]; then
        case "$V" in master|stable|dev) ;; *) err "release_type 必须是 master/stable/dev" ;; esac
        _fw_add release_type "$V"
    fi

    for _pk in mix_port redir_port db_port dns_port tproxy_port; do
        V=$(P "$_pk")
        if [ -n "$V" ]; then
            _is_num "$V" && [ "${#V}" -le 5 ] && [ "$V" -ge 1 ] && [ "$V" -le 65535 ] || err "$_pk 端口范围 1-65535"
            _psn_ztrim "$V"; V=$_PZ
            _fw_add "$_pk" "$V"
        fi
    done

    V=$(P dns_fallback)
    if [ -n "$V" ]; then
        _has_nl "$V" && err "dns_fallback 不能含换行"
        echo "$V" | grep -qE '^[a-zA-Z0-9._~:/?#&=+,; -]{3,256}$' || err "dns_fallback 含非法字符"
        _fw_add dns_fallback "'$V'"
    fi

    V=$(P secret)
    if [ -n "$V" ]; then
        [ "$V" = "__CLEAR__" ] && _fw_add secret "" || {
            case "$V" in *[!A-Za-z0-9_.+/=~:@-]*) err "secret 仅允许安全字符" ;; esac
            [ "${#V}" -le 128 ] || err "secret 过长"
            _fw_add secret "$V"
        }
    fi

    V=$(P hostdir)
    if [ -n "$V" ]; then
        _has_nl "$V" && err "hostdir 非法"
        echo "$V" | grep -qE '^:[0-9]{2,5}(/[A-Za-z0-9_./-]*)?$|^/[A-Za-z0-9_./-]+$' || err "hostdir 格式错（如 :9999/ui 或 /clash/ui）"
        _fw_add hostdir "$V"
    fi

    [ -n "$_FW_UPDATES" ] || err "未提交任何修改项"

    _oldIFS=$IFS; IFS='|'
    for _pair in $_FW_UPDATES; do
        _k=${_pair%%=*}; _v=${_pair#*=}
        _crash_cfg_set "$SHELLCRASH_CFG" "$_k" "$_v" || { IFS=$_oldIFS; err "写入 ${_k} 失败（磁盘满？）"; }
    done
    IFS=$_oldIFS

    RESTART=$(P restart)
    if [ "$RESTART" = "1" ] && [ -x "$SHELLCRASH_DIR/start.sh" ]; then
        ( "$SHELLCRASH_DIR/start.sh" restart >/dev/null 2>&1 ) </dev/null >/dev/null 2>&1 &
    fi
    swr_invalidate crash_get.json
    swr_invalidate dashboard.json
    out_json
    printf '{"ok":true,"restarted":%s,"msg":"配置已保存%s"}' \
        "$([ "$RESTART" = "1" ] && echo true || echo false)" \
        "$([ "$RESTART" = "1" ] && echo '，正在后台重启内核' || echo '，重启内核后生效')"
    ;;

# 局域网设备 MAC 黑/白名单过滤
crash_mac_get)
    SHELLCRASH_DIR=$(_crash_dir)
    MAC_F="$SHELLCRASH_DIR/configs/mac"
    CFG_F="$SHELLCRASH_DIR/configs/ShellCrash.cfg"
    out_json
    MFT=$(awk -F'=' '$1=="macfilter_type"{v=$2; gsub(/['\''"\r\t ]/,"",v); print v; exit}' "$CFG_F" 2>/dev/null)
    [ -z "$MFT" ] && MFT="黑名单"
    MACS=""
    if [ -f "$MAC_F" ]; then
        MACS=$(awk '
            /^[[:space:]]*#/ || /^[[:space:]]*$/ { next }
            { m = toupper($1); if (m ~ /^[0-9A-F]{2}(:[0-9A-F]{2}){5}$/) { if (c++) printf ","; printf "\"%s\"", m } }
        ' "$MAC_F" 2>/dev/null)
    fi
    printf '{"macfilter_type":"%s","macs":[%s]}' "$(_jesc_inline "$MFT")" "$MACS"
    ;;

crash_mac_set)
    SHELLCRASH_DIR=$(_crash_dir)
    MAC_F="$SHELLCRASH_DIR/configs/mac"
    CFG_F="$SHELLCRASH_DIR/configs/ShellCrash.cfg"
    [ -d "$SHELLCRASH_DIR/configs" ] || err "ShellCrash 配置目录不存在"
    MFT=$(P macfilter_type)
    if [ -n "$MFT" ]; then
        case "$MFT" in "黑名单"|"白名单") ;; *) err "macfilter_type 必须是 黑名单 或 白名单" ;; esac
    fi
    RAW_MACS=$(P macs)
    _MACTMP="$SHELLCRASH_DIR/configs/.mac.new.$$"
    : > "$_MACTMP" 2>/dev/null || err "无法写 mac 临时文件"
    _oldIFS=$IFS; IFS=',
 '
    for _m in $RAW_MACS; do
        [ -z "$_m" ] && continue
        _mu=$(printf '%s' "$_m" | tr 'a-f' 'A-F')
        echo "$_mu" | grep -qE '^([0-9A-F]{2}:){5}[0-9A-F]{2}$' || { IFS=$_oldIFS; rm -f "$_MACTMP"; err "MAC 格式错: $_m"; }
        printf '%s\n' "$_mu" >> "$_MACTMP"
    done
    IFS=$_oldIFS
    mv -f "$_MACTMP" "$MAC_F" || { rm -f "$_MACTMP"; err "mac 文件落盘失败"; }
    if [ -n "$MFT" ] && [ -f "$CFG_F" ]; then
        _crash_cfg_set "$CFG_F" "macfilter_type" "$MFT" || err "macfilter_type 写入失败"
    fi
    swr_invalidate crash_get.json
    out_json
    printf '{"ok":true,"msg":"MAC 过滤列表已保存，重启 ShellCrash 后生效"}'
    ;;

# 配置文件查看与保存（rules.yaml / user.yaml / proxies.yaml / ShellCrash.cfg）
crash_file_get)
    SHELLCRASH_DIR=$(_crash_dir)
    TARGET=$(P target)
    case "$TARGET" in
        rules)   FPATH="$SHELLCRASH_DIR/yamls/rules.yaml" ;;
        user)    FPATH="$SHELLCRASH_DIR/yamls/user.yaml" ;;
        proxies) FPATH="$SHELLCRASH_DIR/yamls/proxies.yaml" ;;
        cfg)     FPATH="$SHELLCRASH_DIR/configs/ShellCrash.cfg" ;;
        *) err "target 必须是 rules / user / proxies / cfg" ;;
    esac
    out_json
    if [ -f "$FPATH" ]; then
        if [ "$TARGET" = "cfg" ]; then
            C=$(sed -E -e "s/^([[:space:]]*mi_autoSSH_pwd=).*/\1[REDACTED]/" \
                       -e "s/^([[:space:]]*secret=).*/\1[REDACTED]/" \
                       -e "s/^([[:space:]]*authentication=).*/\1[REDACTED]/" \
                       -e "s/^([[:space:]]*push_[A-Za-z0-9_]*=).*/\1[REDACTED]/" \
                       -e "s|(token=)[^&'\"\\\\ ]+|\1[REDACTED]|g" \
                       "$FPATH" 2>/dev/null | jesc)
        else
            C=$(head -c 200000 "$FPATH" 2>/dev/null | jesc)
        fi
        SZ=$(wc -c < "$FPATH" 2>/dev/null || echo 0)
    else
        C=""; SZ=0
    fi
    printf '{"ok":true,"target":"%s","path":"%s","size":%d,"content":"%s"}' \
        "$TARGET" "$(_jesc_inline "$FPATH")" "${SZ:-0}" "$C"
    ;;

crash_file_save)
    SHELLCRASH_DIR=$(_crash_dir)
    TARGET=$(P target)
    PRESET=$(P preset)
    case "$TARGET" in
        rules)   FPATH="$SHELLCRASH_DIR/yamls/rules.yaml" ;;
        user)    FPATH="$SHELLCRASH_DIR/yamls/user.yaml" ;;
        proxies) FPATH="$SHELLCRASH_DIR/yamls/proxies.yaml" ;;
        *) err "仅允许保存 rules / user / proxies（cfg 请通过参数表单修改）" ;;
    esac
    mkdir -p "$(dirname "$FPATH")" 2>/dev/null || err "目录创建失败"
    [ -f "$FPATH" ] && cp "$FPATH" "${FPATH}.bak" 2>/dev/null || true

    if [ "$PRESET" = "block_public_dns" ] && [ "$TARGET" = "rules" ]; then
        if grep -q "8\.8\.8\.8/32" "$FPATH" 2>/dev/null; then
            out_json
            printf '{"ok":true,"msg":"rules.yaml 已包含公共 DNS 屏蔽规则，无需重复添加"}'
            exit 0
        fi
        _FTMP="$(dirname "$FPATH")/.sc_file.tmp.$$"
        cat > "$_FTMP" <<'DNSEOF'
# 阻止客户端硬编码公共 DoH/DNS 超时回落到路由器 :53（保留 1.1.1.1 作上游回退）
- IP-CIDR,8.8.8.8/32,REJECT,no-resolve
- IP-CIDR,8.8.4.4/32,REJECT,no-resolve
- IP-CIDR,9.9.9.9/32,REJECT,no-resolve
- IP-CIDR,149.112.112.112/32,REJECT,no-resolve
- IP-CIDR,208.67.222.222/32,REJECT,no-resolve
- IP-CIDR,208.67.220.220/32,REJECT,no-resolve
- IP-CIDR,94.140.14.14/32,REJECT,no-resolve
- IP-CIDR,94.140.15.15/32,REJECT,no-resolve
DNSEOF
        [ -f "$FPATH" ] && cat "$FPATH" >> "$_FTMP" 2>/dev/null
        mv -f "$_FTMP" "$FPATH" || { rm -f "$_FTMP"; err "写入 rules.yaml 失败"; }
        out_json
        printf '{"ok":true,"msg":"已添加公共 DNS REJECT 规则（已备份原文件为 rules.yaml.bak），重启内核生效"}'
        exit 0
    fi

    CONTENT=$(P content)
    [ "${#CONTENT}" -le 240000 ] || err "内容超过 240KB 限制"
    _FTMP="$(dirname "$FPATH")/.sc_file.tmp.$$"
    printf '%s\n' "$CONTENT" > "$_FTMP" 2>/dev/null || { rm -f "$_FTMP"; err "临时文件写入失败（磁盘满？）"; }
    chmod 600 "$_FTMP" 2>/dev/null || true
    mv -f "$_FTMP" "$FPATH" || { rm -f "$_FTMP"; err "落盘失败"; }
    SZ=$(wc -c < "$FPATH" 2>/dev/null || echo 0)
    out_json
    printf '{"ok":true,"size":%d,"msg":"已保存到 %s（已备份 .bak），重启内核后生效"}' "${SZ:-0}" "$(_jesc_inline "$FPATH")"
    ;;

# 设置主订阅链接 Url= 并可选立即拉取配置
crash_set_url)
    SHELLCRASH_DIR=$(_crash_dir)
    SHELLCRASH_CFG="$SHELLCRASH_DIR/configs/ShellCrash.cfg"
    [ -f "$SHELLCRASH_CFG" ] || err "ShellCrash.cfg 不存在"
    URL=$(P url)
    [ -z "$URL" ] && err "url 不能为空"
    _has_nl "$URL" && err "url 格式错"
    echo "$URL" | grep -qE '^https?://[a-zA-Z0-9._~:/?#@!$&'"'"'()*+,;=%-]+$' || err "url 格式错（仅 http/https 且不含空白）"
    _crash_cfg_set "$SHELLCRASH_CFG" "Url" "'$URL'" || err "写入 Url 失败"
    FETCH=$(P fetch)
    if [ "$FETCH" = "1" ] && [ -x "$SHELLCRASH_DIR/task/task.sh" ]; then
        _CRLOCK=/tmp/_crash_task_105.lock
        exec 9>>"$_CRLOCK" 2>/dev/null
        if flock -n 9; then
            echo "$$" >&9 2>/dev/null
            touch /tmp/_crash_update.log 2>/dev/null
            ( "$SHELLCRASH_DIR/start.sh" get_core_config 9>&- </dev/null >/tmp/_crash_update.log 2>&1; \
              "$SHELLCRASH_DIR/start.sh" restart 9>&- </dev/null >>/tmp/_crash_update.log 2>&1; : ) </dev/null >/dev/null 2>&1 &
        fi
    fi
    swr_invalidate crash_get.json
    out_json
    printf '{"ok":true,"msg":"主订阅链接已保存%s"}' "$([ "$FETCH" = "1" ] && echo '，正在后台拉取配置并重启' || echo '')"
    ;;

# CrashCore 运行时日志
crash_core_logs)
    out_json
    if [ -f /tmp/ShellCrash/ShellCrash.log ]; then
        L=$(tail -120 /tmp/ShellCrash/ShellCrash.log 2>/dev/null | jesc)
    else
        L=$(tail -200 /tmp/messages 2>/dev/null | grep -iE 'ShellCrash|CrashCore|mihomo|sing-box' | tail -100 | jesc)
        [ -z "$L" ] && L="(暂无 CrashCore 运行日志)"
    fi
    printf '{"log":"%s"}' "$L"
    ;;

*) _SEG_HIT=0 ;;
esac; _SEG_RC=$?; [ "$_SEG_HIT" = 1 ] && exit "$_SEG_RC"
_SEG_HIT=1
case "$ACTION" in

# ============ 小米中枢网关 Tier-2 runc 拆包省资源模块 ============
mihub_status)
    out_json
    RUNC_MGR="/data/usr/optimize/central-runc.sh"
    ROOTFS="/data/other/central_rootfs"
    VER_FILE="/data/other/central_rootfs.version"
    DISABLE_FLAG="/data/usr/optimize/.disable-runc-central"

    SUPPORTED=false
    { [ -x /data/docker/runc ] || [ -f /etc/init.d/mi_docker ] || [ -d /data/central ]; } && SUPPORTED=true
    BOUND=false
    [ "$(uci -q get miio_ot.ot.bound 2>/dev/null)" = "1" ] && BOUND=true
    SCRIPTS_OK=false
    [ -x "$RUNC_MGR" ] && SCRIPTS_OK=true
    DISABLED=false
    [ -f "$DISABLE_FLAG" ] && DISABLED=true
    ROOTFS_READY=false
    [ -x "$ROOTFS/bin/busybox" ] && ROOTFS_READY=true
    HOOKS_MOUNTED=false
    grep -q " /usr/bin/central_software_pack.sh " /proc/mounts 2>/dev/null && \
        grep -q " /usr/bin/miot_centralctld_hook.sh " /proc/mounts 2>/dev/null && HOOKS_MOUNTED=true
    BOOT_HOOK=false
    grep -q "central-runc\.sh" /data/auto_start.sh 2>/dev/null && BOOT_HOOK=true
    NGX_MIHUB=false
    [ -f /etc/nginx/conf.d/7777.conf ] && grep -q 'mihub' /etc/nginx/conf.d/7777.conf 2>/dev/null && NGX_MIHUB=true

    RUNC_RUN=false
    if [ -x /data/docker/runc ]; then
        /data/docker/runc --root /tmp/runc_state state miot_central 2>/dev/null | grep -q '"running"' && RUNC_RUN=true
    fi

    set -- $(pidof dockerd 2>/dev/null); DK_PID=${1:-}
    set -- $(pidof containerd 2>/dev/null); CT_PID=${1:-}
    DK_RUN=false; [ -n "$DK_PID" ] && DK_RUN=true
    CT_RUN=false; [ -n "$CT_PID" ] && CT_RUN=true
    DK_CONT=false
    [ -S /var/run/docker.sock ] && /data/docker/docker ps 2>/dev/null | grep -qsw miot_central && DK_CONT=true

    DK_RSS=0; CT_RSS=0
    [ -n "$DK_PID" ] && DK_RSS=$(awk '/^VmRSS:/{print $2; exit}' "/proc/$DK_PID/status" 2>/dev/null)
    [ -n "$CT_PID" ] && CT_RSS=$(awk '/^VmRSS:/{print $2; exit}' "/proc/$CT_PID/status" 2>/dev/null)
    _is_num "$DK_RSS" || DK_RSS=0
    _is_num "$CT_RSS" || CT_RSS=0

    VER=$(cat "$VER_FILE" 2>/dev/null || true)
    [ -z "$VER" ] && VER="unknown"

    ROLE="secondary"
    ACTIVE_IP=""
    if [ "$RUNC_RUN" = "true" ] && [ -x /data/docker/runc ]; then
        if /data/docker/runc --root /tmp/runc_state exec miot_central busybox ps </dev/null 2>/dev/null | grep -v secondary | grep -q "/usr/sbin/nginx -c"; then
            ROLE="primary"
            ACTIVE_IP="127.0.0.1"
        fi
    fi
    if [ -z "$ACTIVE_IP" ]; then
        ACTIVE_IP=$(netstat -nt 2>/dev/null | awk '$5 ~ /:18883$/ && $6 == "ESTABLISHED" { sub(/:.*/, "", $5); print $5; exit }')
    fi
    [ -z "$ACTIVE_IP" ] && [ -f /tmp/mihub_last_primary_ip ] && ACTIVE_IP=$(cat /tmp/mihub_last_primary_ip 2>/dev/null)
    case "$ACTIVE_IP" in *[!0-9.]*|"") ACTIVE_IP="127.0.0.1" ;; esac

    MODE="stopped"
    if [ "$RUNC_RUN" = "true" ]; then
        MODE="runc"
    elif [ "$DK_CONT" = "true" ] || [ "$DK_RUN" = "true" ]; then
        MODE="docker"
    elif [ "$SUPPORTED" = "false" ]; then
        MODE="unsupported"
    fi

    printf '{"ok":true,"supported":%s,"bound":%s,"scripts_installed":%s,"disabled":%s,"rootfs_ready":%s,"hooks_mounted":%s,"boot_hook":%s,"nginx_mihub":%s,"mode":"%s","runc_running":%s,"dockerd_running":%s,"containerd_running":%s,"docker_container_running":%s,"dockerd_rss_kb":%d,"containerd_rss_kb":%d,"version":"%s","role":"%s","active_ip":"%s"}' \
        "$SUPPORTED" "$BOUND" "$SCRIPTS_OK" "$DISABLED" "$ROOTFS_READY" "$HOOKS_MOUNTED" "$BOOT_HOOK" "$NGX_MIHUB" \
        "$MODE" "$RUNC_RUN" "$DK_RUN" "$CT_RUN" "$DK_CONT" "$DK_RSS" "$CT_RSS" \
        "$(_jesc_inline "$VER")" "$ROLE" "$ACTIVE_IP"
    ;;

mihub_action)
    ACT=$(P act)
    case "$ACT" in
        enable|rollback|restart|start|stop|sync_rootfs) ;;
        *) err "act 必须是 enable / rollback / restart / start / stop / sync_rootfs" ;;
    esac
    RUNC_MGR="/data/usr/optimize/central-runc.sh"
    [ -x "$RUNC_MGR" ] || err "未安装 central-runc.sh（请先部署/升级面板完整包）"

    exec 9>>/tmp/_mihub_action.lock 2>/dev/null
    flock -n 9 || err "中枢切换任务正在执行，请稍后查看日志"
    echo "$$" >&9 2>/dev/null
    touch /tmp/_mihub_action.log 2>/dev/null
    [ -f /tmp/_mihub_action.log ] || err "日志创建失败（/tmp 满？）"

    (
        exec 9>&-
        case "$ACT" in
            enable)
                rm -f /data/usr/optimize/.disable-runc-central
                if [ ! -f /data/auto_start.sh ]; then
                    echo "#用于自定义需要开机启动的功能或者命令，会在开机后自动运行" > /data/auto_start.sh
                fi
                if ! grep -q "central-runc\.sh" /data/auto_start.sh 2>/dev/null; then
                    echo "/data/usr/optimize/central-runc.sh boot_ensure >/dev/null 2>&1 & # central-runc" >> /data/auto_start.sh
                    chmod +x /data/auto_start.sh 2>/dev/null || true
                fi
                if ! grep -q "central-runc\.sh" /etc/crontabs/root 2>/dev/null; then
                    echo "*/10 * * * * /data/usr/optimize/central-runc.sh ensure >/dev/null 2>&1" >> /etc/crontabs/root
                    /etc/init.d/cron restart >/dev/null 2>&1 || true
                fi
                "$RUNC_MGR" switch_to_runc
                ;;
            rollback)
                "$RUNC_MGR" rollback_to_docker
                ;;
            restart)
                "$RUNC_MGR" restart
                ;;
            start)
                "$RUNC_MGR" start
                ;;
            stop)
                "$RUNC_MGR" stop
                ;;
            sync_rootfs)
                "$RUNC_MGR" export_from_docker
                ;;
        esac
    ) </dev/null >/tmp/_mihub_action.log 2>&1 &
    swr_invalidate dashboard.json
    out_json
    printf '{"ok":true,"act":"%s","msg":"已发起后台操作，请查看状态与日志"}' "$ACT"
    ;;

mihub_action_log)
    out_json
    _MRUN=false
    if [ -f /tmp/_mihub_action.lock ]; then
        ( exec 9>>/tmp/_mihub_action.lock 2>/dev/null; flock -n 9 ) || _MRUN=true
    fi
    if [ -f /tmp/_mihub_action.log ]; then
        L=$(tail -80 /tmp/_mihub_action.log 2>/dev/null | jesc)
    else
        L="(暂无中枢操作日志)"
    fi
    printf '{"log":"%s","running":%s}' "$L" "$_MRUN"
    ;;

*) _SEG_HIT=0 ;;
esac; _SEG_RC=$?; [ "$_SEG_HIT" = 1 ] && exit "$_SEG_RC"
_SEG_HIT=1
case "$ACTION" in

# ============ 系统信息（只读，不含改密码） ============
sys_health)
    out_json
    # cron 心跳
    if [ -f /tmp/wan2admin_cron.last ]; then
        CRON_LAST=$(cat /tmp/wan2admin_cron.last 2>/dev/null)
    else
        CRON_LAST=$(stat -c %Y /tmp/wan2admin_seen_devices 2>/dev/null || echo 0)
    fi
    # R110: 与 freeze_get 同款 _is_num — 同一文件那边有守卫这边裸算，
    # 内容异常时 ash $(( )) 直接 fatal，整个 sys_health JSON 断在半截
    _is_num "$CRON_LAST" || CRON_LAST=0
    CRON_AGE=$((_NOW - CRON_LAST))

    # 性能：单 awk 完成 /proc/meminfo（替代 3 个独立 awk 调用）
    MEM_LINE=$(awk '
        /^MemTotal:/   { t=$2 }
        /^MemFree:/    { f=$2 }
        /^MemAvailable:/ { a=$2 }
        END {
            if (a == "") a = f
            up = (t > 0) ? int((t-a)*100/t) : 0
            printf "%d %d %d %d", t, f, a, up
        }
    ' /proc/meminfo)
    # 性能：用 `set --` 内建分词替代 4 个 echo|cut fork（每个 ~3ms）
    set -- $MEM_LINE
    MEM_TOTAL=$1; MEM_FREE=$2; MEM_AVAIL=$3; MEM_USED_PCT=$4

    # 性能：单 ps -ef 一次过完所有进程，本地 awk 匹配 — 替代 4 个 pgrep fork
    SVC_LINE=$(ps w 2>/dev/null | awk '
        /mwan3track/ && !/awk/ { m=1 }
        /wireguard-go/ && !/awk/ { w=1 }
        /CrashCore/ && !/awk/ { c=1 }
        /uhttpd.*7777/ && !/awk/ { u=1 }
        END { printf "%d %d %d %d", m+0, w+0, c+0, u+0 }
    ')
    # 性能：用 set 内建分词替代 4×2 = 8 个 echo|cut fork；纯参数赋值不再 subshell
    set -- $SVC_LINE
    [ "$1" = 1 ] && M=true || M=false
    [ "$2" = 1 ] && W=true || W=false
    [ "$3" = 1 ] && C=true || C=false
    [ "$4" = 1 ] && U=true || U=false
    # R312: ddns 改报 cron 驱动的 dual-ddns（ddns-go 已停用，无常驻进程可查）；
    # 口径同 ddns_get 的 running —— cron 行在即视为在跑。
    dual_ddns_cron_on && D=true || D=false
    LOAD=$(awk '{printf "%s %s %s", $1, $2, $3}' /proc/loadavg)

    # 日志列表（du 慢，先省了；磁盘热点缓存 60s）
    # 性能：单次 stat 批量取所有文件的 mtime/size，替代原 per-file "stat" cmd|getline
    # （每文件 fork sh+stat = 8 文件 16 fork → 现在固定 stat+sort+head+awk 4 fork）
    # sort -rn 按 %Y mtime 降序 = 原 ls -t 语义
    # R223: 扫描目录与部署形态错位（R222 logs 三源同族）— 原 glob 只扫
    # /data/log/*.log，但本机日志政策「一律不写闪存」（audit-20260814-flashwear
    # 写入方全量盘点：/data/log 不存在），真实日志全在 /tmp：syslog-ng →
    # /tmp/messages、logrotate 轮转 → /tmp/log/、wg-up/dual-ddns/sqm-uplink/
    # agh_debug/wan2admin 全家/_crash_* → /tmp/*.log → logs 恒 []，sysinfo
    # 「最近日志」卡永不渲染 — 而 tmpfs 日志无界涨正是本机最危险形态之一
    # （vm.panic_on_oom=2 = /tmp 撑满即整机 panic），该观测面等于天生失明。
    # 改扫真实拓扑；原 /data/log glob 保留殿后（部署差异时行为不变）；
    # stat 仍单次调用 fork 数不变，缺席 glob 字面量传给 stat 静默失败
    # （2>/dev/null — /data/log 缺席时本就依赖此行为）
    LOG_FILES=$(stat -c '%Y %s %n' /tmp/messages /tmp/*.log /tmp/log/* /data/log/*.log 2>/dev/null | sort -rn | head -8 | awk 'BEGIN{ORS=""}
        # R116b: 文件名含换行时 stat 输出拆成两行，残片行无 "mtime size " 前缀 —
        # mt/sz 取到路径残片或空，"size":, 直接打断整个 sys_health JSON（du 热点
        # 同族，见下方 _du_compute；此处 head -8 而 /data/log 通常不足 8 个文件，
        # 残片必然入选，暴露面更大）。非 du/stat 记录格式的行直接跳过
        !/^[0-9]+ [0-9]+ / { next }
        {
            mt = $1; sz = $2
            # R223: 保留全路径（原剥目录只留 basename）— 源现在横跨
            # /tmp、/tmp/log、/data/log 三处，全路径消除跨目录同名歧义
            # （du 热点表本就显示全路径，风格一致）
            n = $0; sub(/^[0-9]+ [0-9]+ /, "", n)
            gsub(/\\/, "\\\\", n); gsub(/"/, "\\\"", n)
            # R124b: 控制字符 → ?（R116b 只堵了换行拆行残片；\t/\x01 等仍
            # 留在文件名里裸进 JSON 字符串，一个怪名 .log 文件让整个
            # sys_health JSON.parse 挂 — 沙箱复现；_du_compute 同轮同修）
            gsub(/[\001-\037]/, "?", n)
            if (emitted++) print ","
            printf "{\"name\":\"%s\",\"size\":%s,\"mtime\":%s}", n, sz, mt
        }
    ' 2>/dev/null)

    # 磁盘热点：缓存 60s（du /data/other_vol 一遍要 200+ms，又不可能每 5s 变）
    HOT_CACHE=/tmp/wan2admin_du_cache.json
    if [ -f "$HOT_CACHE" ]; then
        HOT_MTIME=$(stat -c %Y "$HOT_CACHE" 2>/dev/null)
        HOT_AGE=$((_NOW - ${HOT_MTIME:-0}))
    else
        HOT_AGE=999999
    fi
    if [ "$HOT_AGE" -gt 60 ]; then
        # 后台异步刷新：本次返回旧值，下次返回新值（不阻塞本次响应）
        # 治理：走 swr_refresh（flock -n）— du /data 是全 api.sh 最重的后台任务
        # (200ms+ 全盘扫)，原来陈旧窗口内并发 sys_health 会各自 fork 一个 du 叠着跑
        _du_compute() {
            # R116: 路径取 $2 会把含空格的目录名截在首个空格（"My Backup" 只剩
            # /data/other/My，热点指错目录）— du 输出是 "KB<Tab>路径"，改取 $0
            # 剥掉首字段（上方 LOG_FILES 的 stat 解析一直是这么做的，这里漏了）
            # R116b: 目录名含换行时 du 记录拆成两行，残片行 $1 是路径残片 →
            # "kb":name 非法 JSON（sort -rn 把残片按 0 排最后，条目 ≥5 时被
            # head -5 碰巧截掉；真机 /data 恰只有 4 个目录，1 个换行名即打挂
            # 整个 sys_health — 沙箱 4 条目复现 JSON-FAIL）。守卫：无数字首
            # 字段的行跳过；逗号改按命中计数（NR 会把被跳过的行也算进去）
            du -sk /data/other_vol/* /data/other/* 2>/dev/null | sort -rn | head -5 | \
                awk 'BEGIN{ORS=""; print "["}
                    !/^[0-9]+[ \t]/ { next }
                    emitted++ { print "," }
                    # R124b: 控制字符 → ? — R116 修空格截断、R116b 修换行残片，
                    # 目录名内嵌 \t（du 分隔符同款字符）等仍裸进 JSON 字符串，
                    # sys_health 整页 JSON.parse 挂（沙箱复现）
                    { p=$0; sub(/^[0-9]+[ \t]+/,"",p); gsub(/\\/,"\\\\",p); gsub(/"/,"\\\"",p); gsub(/[\001-\037]/,"?",p); printf "{\"path\":\"%s\",\"kb\":%s}", p, $1 }
                    END { print "]" }
                '
        }
        swr_refresh "$HOT_CACHE" _du_compute "du_hotspots"
    fi
    HOT=$(cat "$HOT_CACHE" 2>/dev/null)
    [ -z "$HOT" ] && HOT="[]"

    printf '{"cron_last_run":%d,"cron_age_sec":%d,"mem_free_kb":%d,"mem":{"total_kb":%s,"avail_kb":%s,"used_pct":%s},"svc":{"mwan3":%s,"wg":%s,"ddns":%s,"crash":%s,"panel":%s},"loadavg":"%s","logs":[%s],"hot":%s}' \
        "$CRON_LAST" "$CRON_AGE" "${MEM_FREE:-0}" "${MEM_TOTAL:-0}" "${MEM_AVAIL:-0}" "${MEM_USED_PCT:-0}" "$M" "$W" "$D" "$C" "$U" "$LOAD" "$LOG_FILES" "$HOT"
    ;;

sys_info)
    out_json
    UNAME=$(uname -a)
    UPTIME_S=$(uptime)
    # 性能：单 awk 一遍取型号+固件（原 MODEL grep|cut|tr 3 fork + FW grep|cut 2 fork → 1）
    # 顺带修复：旧 FW 提取不剥引号，界面显示 'R23.x'（带引号）— 现两值统一剥
    # R110: $2 → substr — -F'=' 的 $2 在描述值内含 = 时截断（同 crash_versions 修法）
    _REL=$(awk -F'=' '
        /DESCRIPTION/ { d = substr($0, index($0, "=") + 1); gsub(/'\''/, "", d) }
        /REVISION/    { r = substr($0, index($0, "=") + 1); gsub(/'\''/, "", r) }
        END { printf "%s|%s", d, r }
    ' /etc/openwrt_release 2>/dev/null)
    MODEL=${_REL%%|*}
    FW=${_REL#*|}
    # 参数扩展替代 cut fork（小优化但累计可观 — sys_info 是常用诊断 endpoint）
    _W1=$(wan_status_raw wan);   TMP=${_W1#*|}; W1_IP=${TMP%%|*}
    _W2=$(wan_status_raw wan_2); TMP=${_W2#*|}; W2_IP=${TMP%%|*}
    DISK=$(df -h | head -10)
    INFO=$(printf '%s\n%s\n%s\n%s\n\n=== WAN ===\nWAN1: %s\nWAN2: %s\n\n=== 磁盘 ===\n%s' \
        "系统: $UNAME" "型号: $MODEL" "运行: $UPTIME_S" "固件: $FW" \
        "$W1_IP" "$W2_IP" "$DISK")
    printf '{"info":"%s"}' "$(echo "$INFO" | jesc)"
    ;;

*) _SEG_HIT=0 ;;
esac; _SEG_RC=$?; [ "$_SEG_HIT" = 1 ] && exit "$_SEG_RC"
_SEG_HIT=1
case "$ACTION" in

# ============ 流量审计（防盗用） ============
traffic_alert_history)
    out_json
    ALERT_LOG=/tmp/wan2admin_alerts.log
    if [ ! -f "$ALERT_LOG" ]; then
        printf '{"history":[]}'
        exit 0
    fi
    # 最近 50 条
    # 安全：msg/key 可能含 DHCP 客户端控制的字符（HOST），必须 JSON-escape
    # 否则有 stored XSS / JSON 破坏风险
    # R104: 补裸控制字符 (0x00-0x1F 除 \r\t) → ? — JSON 规范禁止，漏掉会让
    # JSON.parse 整个挂（errlog_get 早有此处理，这里此前漏了）；
    # 头部逗号改 awk 内 sep 变量处理，去掉尾随 sed（-1 fork）
    HIST=$(tail -50 "$ALERT_LOG" | awk -F'|' '
    function jesc(s,   r) {
        r = s
        gsub(/\\/, "\\\\", r)
        gsub(/"/, "\\\"", r)
        gsub(/\r/, "\\r", r)
        gsub(/\t/, "\\t", r)
        gsub(/[\001-\010\013\014\016-\037]/, "?", r)
        return r
    }
    NR>0 {
        ts=$1; key=jesc($2); lvl=jesc($3); msg=jesc($4)
        # ts 必须为纯数字 — 后端用于 Date 渲染
        # R146: 补 ≤10 位上限 — 撕裂粘连 ts（11~19 位纯数字，R136 家族）穿过
        # 纯数字正则后以 1.7e16 级 JSON 数字下发，前端 new Date(ts*1000) 直接
        # Invalid Date 假数据行（沙箱 dispatch 复现）；粘连行本身已损坏，整行跳过
        if (ts !~ /^[0-9]+$/ || length(ts) > 10) next
        printf "%s{\"ts\":%s,\"key\":\"%s\",\"level\":\"%s\",\"msg\":\"%s\"}", sep, ts, key, lvl, msg
        sep = ","
    }')
    printf '{"history":[%s]}' "$HIST"
    ;;

*) _SEG_HIT=0 ;;
esac; _SEG_RC=$?; [ "$_SEG_HIT" = 1 ] && exit "$_SEG_RC"
_SEG_HIT=1
case "$ACTION" in

# ============ 参数调整 ============
params_get)
    out_json
    # 性能：单次 uci show + awk 替代 7 个 uci -q get fork（每个 ~8ms = 56ms 省下）
    # R124: 值先剥控制字符 — 下方改用 \001 当字段分隔符，值内混入同字节会再造错位
    PARAMS=$(uci show mwan3 2>/dev/null | awk -F'[.=]' '
        { val=$0; sub(/^[^=]+=/, "", val); gsub(/'"'"'/, "", val); gsub(/[\001-\037]/, "", val) }
        $2=="default_rule" && $3=="use_policy" { policy=val }
        $2=="default_rule" && $3=="sticky"     { sticky=val }
        $2=="default_rule" && $3=="timeout"    { timeout=val }
        $2=="wan"   && $3=="bandwidth"         { wan_bw=val }
        $2=="wan_2" && $3=="bandwidth"         { wan2_bw=val }
        END {
            if (policy=="") policy="balanced"
            if (sticky=="1") s="true"; else s="false"
            if (timeout=="") timeout=600
            if (wan_bw=="") wan_bw=1250
            if (wan2_bw=="") wan2_bw=1000
            # R124: 分隔符 | → \001 — SSH 手改 uci 值含 | 时（use_policy="bal|anced"
            # 沙箱复现）五字段全体左移，policy 残段顶进 sticky 槽位、经 "sticky":%s
            # 裸插产出 {"sticky":anced} → 整个 JSON 非法，参数页整页打不开。
            # \001 已在上面剥净，值不可能再撞分隔符
            printf "%s\001%s\001%s\001%s\001%s", policy, s, timeout, wan_bw, wan2_bw
        }
    ')
    oldIFS=$IFS; IFS=$(printf '\001')
    # R124: set -f — IFS 拆分出的字段还会做路径名展开，值含 * 时被 cwd 文件名
    # 顶替（crash_cron_add 的 set -f 同款防护，此处一直裸奔）
    set -f; set -- $PARAMS; set +f
    IFS=$oldIFS
    MWAN3_DEFAULT_POLICY=$1; MWAN3_STICKY=$2; MWAN3_STICKY_TIMEOUT=$3
    MWAN3_WAN_BW=$4; MWAN3_WAN2_BW=$5
    # 安全：同 mwan3_get — uci 值裸插 JSON 前的白名单守卫（0 fork）
    case "$MWAN3_DEFAULT_POLICY" in *[!a-zA-Z0-9_-]*) MWAN3_DEFAULT_POLICY='?' ;; esac
    # R124: sticky 是本端点唯一裸插 %s 且无守卫的字段（awk 端恒产 true/false，
    # 但读侧防线须独立成立 — R110 原则）；非布尔一律回 false 保 JSON 恒合法
    case "$MWAN3_STICKY" in true|false) ;; *) MWAN3_STICKY=false ;; esac
    # R119: 数值三兄弟走 printf %d — busybox 把前导零按八进制解析（0600→384）、
    # 非数字报 invalid number 吐 0 + stderr 噪声（uci 手改可注入；沙箱复现）。
    # 非法即回默认（与 awk END 空值默认一致）
    case "$MWAN3_STICKY_TIMEOUT" in ''|*[!0-9]*|0?*) MWAN3_STICKY_TIMEOUT=600 ;; esac
    case "$MWAN3_WAN_BW"        in ''|*[!0-9]*|0?*) MWAN3_WAN_BW=1250 ;; esac
    case "$MWAN3_WAN2_BW"       in ''|*[!0-9]*|0?*) MWAN3_WAN2_BW=1000 ;; esac

    # R312: dual-ddns 由 cron 每分钟跑一次，周期固定 60s（与 ddns_get 的 interval 一致），
    # 不再从停用的 ddns-go 进程 -f 参数读。
    DDNS_INTERVAL=60
    # 兼容 "ListenPort = X" 和 "ListenPort=X" 两种写法，只留数字
    WG_LISTEN=$(awk 'tolower($0) ~ /listenport/ { gsub(/[^0-9]/, ""); if (length($0)) { print; exit } }' /data/other/wg/wg0.conf 2>/dev/null)
    _is_num "$WG_LISTEN" || WG_LISTEN=""
    ALERT_MBPS=$(uci -q get wan2admin.alert.mbps_threshold 2>/dev/null || echo 50)
    ALERT_CONN=$(uci -q get wan2admin.alert.conn_threshold 2>/dev/null || echo 200)
    # R119: 此前完全裸奔进 printf %d — 非数字 uci 值报 invalid number 吐 0 +
    # stderr 噪声，0200 一类前导零按八进制吐 128（沙箱复现）
    case "$ALERT_MBPS" in ''|*[!0-9]*|0?*) ALERT_MBPS=50 ;; esac
    case "$ALERT_CONN" in ''|*[!0-9]*|0?*) ALERT_CONN=200 ;; esac

    printf '{"mwan3":{"default_policy":"%s","sticky":%s,"sticky_timeout":%d,"wan_bandwidth":%d,"wan2_bandwidth":%d},"ddns":{"interval":%d},"wg":{"listen_port":"%s"},"alert":{"mbps":%d,"conn":%d}}' \
        "$MWAN3_DEFAULT_POLICY" "$MWAN3_STICKY" "${MWAN3_STICKY_TIMEOUT:-600}" \
        "${MWAN3_WAN_BW:-1250}" "${MWAN3_WAN2_BW:-1000}" \
        "${DDNS_INTERVAL:-300}" "${WG_LISTEN:-51820}" \
        "${ALERT_MBPS:-50}" "${ALERT_CONN:-200}"
    ;;

params_set)
    KEY=$(P key)
    VAL=$(P value)
    SAVE=$(P save)

    # 白名单允许调的参数 + 严格输入校验。
    # R106 确定性 bug（vlan_set R104 / ports_set_vlan R105 同根因，参数页漏修）：
    # 原来 save=0（试运行）也执行 uci set —— 改动进 mwan3/wan2admin 暂存区后，
    # 之后任何 `uci commit mwan3`（另一个参数的 💾 保存、mwan3QuickPolicy、
    # wizard 一键优化）都会把这条**未确认的试运行改动一并提交并 restart 应用**；
    # 且 set 不 commit 不 restart 本就不改运行时 + mwan3_get 读暂存区还会把
    # 假策略显示成当前值。现改为：先校验出 UCI_KEY，只有 save=1 才 set+commit；
    # dry-run 纯校验零副作用（顺带 revert 清旧版 bug 残留的暂存区）。
    UCI_KEY=""
    case "$KEY" in
        mwan3.default_policy)
            case "$VAL" in balanced|wan_wanb|wanb_wan|wan_only|wanb_only) ;; *) err "policy 取值非法" ;; esac
            UCI_KEY="mwan3.default_rule.use_policy"
            ;;
        mwan3.sticky)
            case "$VAL" in 0|1) ;; *) err "sticky 须 0 或 1" ;; esac
            UCI_KEY="mwan3.default_rule.sticky"
            ;;
        mwan3.sticky_timeout)
            _is_num "$VAL" || err "timeout 须正整数"
            # R142: ipset timeout 值域守卫 0-2147483 — 本机 mwan3（19.07 族，
            # 命名与 drill 实录 mwan3_sticky_v4_* 完全吻合）把该值直传
            # `ipset create ... timeout $timeout`；libipset parse.c
            # ipset_parse_timeout 上限 (UINT_MAX>>1)/1000=2147483（内核按 ms
            # 存 u32，结构性不变量）。2147483s≈24.8 天 — 用户填「30 天」
            # (2592000) 即中招：create 语法错（-! 只吞 already-exists），
            # v4/v6 hash 集建不出来、list:set 空壳，sticky 静默全废而面板
            # 报「已保存」。先查长度再比较：busybox test 对 >2^63 报
            # "out of range" rc=2（仍 fail-closed 但有 stderr 噪声）
            [ "${#VAL}" -le 10 ] && [ "$VAL" -le 2147483 ] || err "timeout 超上限 2147483 秒（≈24.8 天）— ipset 按毫秒存 32 位，越界会让 mwan3 重启时 sticky 集建不出来"
            UCI_KEY="mwan3.default_rule.timeout"
            ;;
        mwan3.wan_bandwidth)
            _is_num "$VAL" || err "带宽须正整数"
            UCI_KEY="mwan3.wan.bandwidth"
            ;;
        mwan3.wan2_bandwidth)
            _is_num "$VAL" || err "带宽须正整数"
            UCI_KEY="mwan3.wan_2.bandwidth"
            ;;
        alert.mbps)
            _is_num "$VAL" || err "阈值须正整数"
            UCI_KEY="wan2admin.alert.mbps_threshold"
            ;;
        alert.conn)
            _is_num "$VAL" || err "阈值须正整数"
            UCI_KEY="wan2admin.alert.conn_threshold"
            ;;
        *)
            err "未知或不允许修改的参数: $KEY"
            ;;
    esac

    # R119: 禁前导零 — _is_num 放行 09/0200，写入 uci 后读侧（params_get/
    # traffic_alerts/mwan3_get）用 busybox printf %d 渲染：0200 按八进制吐 128
    # （阈值静默变错值），09 直接 "invalid number" 吐 0 + stderr 噪声（沙箱复现）。
    # 到这里的 VAL 只可能是白名单策略名/0/1/纯数字，0?* 只会命中前导零数字；
    # 单个 "0" 不匹配 0?*，仍照旧放行
    case "$VAL" in 0?*) err "数值不能带前导零" ;; esac

    if [ "$SAVE" = "1" ]; then
        # R134: 幂等重存门（mwan3_add_port/add_domain 同族）— 参数页 💾 预填值
        # 原样点保存 / mwan3QuickPolicy 点击当前策略时值全等，原来照样 set+
        # commit（/etc/config 属固件持久区 — 闪存整文件重写）+ mwan3.* 还恒
        # mwan3 restart（全 WAN 策略路由重载）。现值全等即零写零 restart 直接
        # saved:true；alert.* 同门顺带零 invalidate（无变更缓存本就准确）。
        # uci get 失败（键不存在/config 缺席）回空必不等于已过校验的 VAL → 照走全路径
        if [ "$(uci -q get "$UCI_KEY" 2>/dev/null)" = "$VAL" ]; then
            out_json
            printf '{"ok":true,"saved":true}'
            exit 0
        fi
        case "$KEY" in
            alert.*)
                # R120 确定性 bug（真 uci 沙箱复现）：/etc/config/wan2admin 全仓无人创建，
                # uci 对不存在的 config 文件一律 "Entry not found" —— set/commit 全部静默
                # 失败但端点照样回 {"ok":true,"saved":true}，阈值永远存不上（读端 -q get
                # 兜底默认值把假象盖住）。uci 不会自建 config 文件，先建空文件（0600：
                # 与 tg token 共用一个文件，内容敏感）
                # R122: `: >` 改 `true >` — `:` 是 POSIX 特殊内建，重定向失败
                # （/etc 只读/磁盘满）按规范直接退出非交互 shell：2>/dev/null 兜不住，
                # CGI 半途死掉回空响应（沙箱复现；busybox ash 实测 true 不退）。
                # 建完补一次存在性校验，建不上就诚实报错（同 R120 反静默失败精神）
                [ -f /etc/config/wan2admin ] || { true > /etc/config/wan2admin; chmod 600 /etc/config/wan2admin; } 2>/dev/null
                [ -f /etc/config/wan2admin ] || err "无法创建 /etc/config/wan2admin（磁盘满或 /etc 只读？）"
                uci -q set wan2admin.alert=settings 2>/dev/null ;;
        esac
        # R179: commit 满盘静默清空守卫（tg_config_set 同轮同修，真 dispatch
        # 沙箱复现）— ENOSPC 下 uci commit 把 0 字节/半截 tmp rename 上真身
        # 且 exit 0：mwan3.* 一次保存 = /etc/config/mwan3 整文件蒸发（双 WAN
        # 接口/策略/规则全灭）且紧跟的无条件 mwan3 restart 用空配置重载 —
        # 面板还回 saved:true。快照 + commit 后 get 回读目标值（destroy →
        # 文件空 + delta 已被 flush → get 必空；mkstemp 抛 IO → delta 已清
        # → get 回旧值，两种失败形态都不等）+ uci show 解析门（mwan3 配置
        # 可超 stdio 4KB 缓冲：almost-full 时前缀落盘、尾部 section 丢失而
        # 目标键恰在前缀内 → 截在行中必炸 parse）。验证通过才 restart /
        # 失效缓存，失败恢复真身 + revert + 诚实 err（未重启任何服务）
        _UCFG=wan2admin
        case "$KEY" in mwan3.*) _UCFG=mwan3 ;; esac
        _ucsnap "$_UCFG"
        uci set "$UCI_KEY=$VAL"
        uci commit "$_UCFG" 2>/dev/null
        if [ "$(uci -q get "$UCI_KEY" 2>/dev/null)" != "$VAL" ] || ! uci -q show "$_UCFG" >/dev/null 2>&1; then
            _ucundo "$_UCFG"
            err "保存失败：/etc/config/$_UCFG 提交未落盘（磁盘满或 /etc 只读？）— 已回滚原配置且未重启服务，请释放空间后重试"
        fi
        rm -f "$_UCSNAP_T" 2>/dev/null
        case "$KEY" in
            mwan3.*) mwan3 restart >/dev/null 2>&1 & ;;
            alert.*)
                # R105: traffic_alerts SWR 10s — 阈值保存后立刻失效缓存，
                # 否则 10s 内 traffic 页还显示旧阈值，像没保存上
                swr_invalidate traffic_alerts.json
                ;;
        esac
    else
        # 防御性：清掉遗留 staging（旧版 dry-run bug 残留），保证零副作用
        case "$KEY" in
            mwan3.*) uci revert mwan3 2>/dev/null ;;
            alert.*) uci revert wan2admin 2>/dev/null ;;
        esac
    fi

    out_json
    printf '{"ok":true,"saved":%s}' "$([ "$SAVE" = "1" ] && echo true || echo false)"
    ;;

*) _SEG_HIT=0 ;;
esac; _SEG_RC=$?; [ "$_SEG_HIT" = 1 ] && exit "$_SEG_RC"
_SEG_HIT=1
case "$ACTION" in

# ============ 固化自动化 ============
# 按 ShellCrash 同款思路：/data 持久脚本 + firewall include + auto_start + cron watchdog
freeze_get)
    out_json
    HAS_STARTUP=false; HAS_FIREWALL=false; HAS_AUTOSTART=false; HAS_CRON=false
    HAS_INIT=false; HAS_SERVICE=false
    [ -x /data/wan2admin_init.sh ] && HAS_STARTUP=true
    FW_PATH=$(uci -q get firewall.wan2admin.path 2>/dev/null)
    FW_ENABLED=$(uci -q get firewall.wan2admin.enabled 2>/dev/null)
    [ "$FW_PATH" = "/data/wan2admin_init.sh" ] && [ "$FW_ENABLED" != "0" ] && HAS_FIREWALL=true
    grep -q "wan2admin_init.sh" /data/auto_start.sh 2>/dev/null && HAS_AUTOSTART=true
    grep -q "wan2admin-cron" /etc/crontabs/root 2>/dev/null && HAS_CRON=true
    # 性能：glob + [ -e ] 替代 ls fork（无匹配时 glob 保持字面量 → -e 假）
    set -- /etc/rc.d/S*wan2admin
    [ -x /etc/init.d/wan2admin ] && [ -e "$1" ] && HAS_INIT=true
    pgrep -f "uhttpd.*(0\.0\.0\.0:7777|127\.0\.0\.1:17777)" >/dev/null 2>&1 && HAS_SERVICE=true

    HAS_HOMEPODS=false; HAS_BAIDU=false; HAS_BYPASS=false; HAS_LEGACY_WEB=false
    if [ -f /etc/firewall.user ]; then
        # 性能：单 awk 一遍出 4 个标志（原 4 个独立 grep，同一小文件读 4 遍）
        set -- $(awk '
            /wan2_homepods/ { hp = 1 }
            /wan2_baidu/ { bd = 1 }
            /shellcrash.*RETURN/ { bp = 1 }
            /wan2admin/ { web = 1 }
            END { printf "%d %d %d %d", hp+0, bd+0, bp+0, web+0 }
        ' /etc/firewall.user 2>/dev/null)
        [ "${1:-0}" = 1 ] && HAS_HOMEPODS=true
        [ "${2:-0}" = 1 ] && HAS_BAIDU=true
        [ "${3:-0}" = 1 ] && HAS_BYPASS=true
        [ "${4:-0}" = 1 ] && HAS_LEGACY_WEB=true
    fi
    # 性能：wc -lc 一次拿行数+字节（原每文件 2×(wc|tr)=4 fork → 1 fork）
    # busybox wc 多文件/组合旗标输出 "行 字节 文件名"，set -- 分词天然去空格
    set -- $(wc -lc /data/wan2admin_init.sh 2>/dev/null)
    START_LINES=${1:-0}; START_SIZE=${2:-0}
    set -- $(wc -lc /etc/firewall.user 2>/dev/null)
    FIRE_LINES=${1:-0}; FIRE_SIZE=${2:-0}
    CRON_LAST=$(cat /tmp/wan2admin_cron.last 2>/dev/null)
    _is_num "$CRON_LAST" || CRON_LAST=0
    CRON_AGE=$((_NOW - CRON_LAST))
    FW_PATH_ESC=$(_jesc_inline "$FW_PATH")
    # 安全：uci 值裸插 JSON 前守卫（同 mwan3_get POL）— 合法值只有 0/1/空
    case "$FW_ENABLED" in *[!0-9]*) FW_ENABLED='?' ;; esac
    printf '{"ok":true,"startup_script":%s,"firewall_include":%s,"auto_start":%s,"cron_watchdog":%s,"init_present":%s,"service_running":%s,"cron_last_run":%d,"cron_age_sec":%d,"startup_size":%d,"startup_lines":%d,"firewall_path":"%s","firewall_enabled":"%s","legacy":{"homepods":%s,"baidu":%s,"bypass":%s,"web_panel":%s,"file_size":%d,"file_lines":%d}}' \
        "$HAS_STARTUP" "$HAS_FIREWALL" "$HAS_AUTOSTART" "$HAS_CRON" "$HAS_INIT" "$HAS_SERVICE" \
        "$CRON_LAST" "$CRON_AGE" "$START_SIZE" "$START_LINES" "$FW_PATH_ESC" "$FW_ENABLED" \
        "$HAS_HOMEPODS" "$HAS_BAIDU" "$HAS_BYPASS" "$HAS_LEGACY_WEB" "$FIRE_SIZE" "$FIRE_LINES"
    ;;

freeze_view)
    TARGET=$(P target)
    [ -z "$TARGET" ] && TARGET=startup
    case "$TARGET" in
        startup)
            TITLE="/data/wan2admin_init.sh"
            CONTENT=$(cat /data/wan2admin_init.sh 2>/dev/null)
            ;;
        firewall)
            TITLE="firewall.wan2admin"
            CONTENT=$(uci show firewall.wan2admin 2>/dev/null)
            ;;
        auto_start)
            TITLE="/data/auto_start.sh"
            CONTENT=$(cat /data/auto_start.sh 2>/dev/null)
            ;;
        cron)
            TITLE="/etc/crontabs/root"
            CONTENT=$(cat /etc/crontabs/root 2>/dev/null)
            ;;
        legacy)
            TITLE="/etc/firewall.user"
            CONTENT=$(cat /etc/firewall.user 2>/dev/null)
            ;;
        *)
            err "未知固化查看目标: $TARGET"
            ;;
    esac
    out_json
    T=$(printf '%s' "$TITLE" | jesc)
    C=$(printf '%s' "$CONTENT" | jesc)
    printf '{"target":"%s","content":"%s"}' "$T" "$C"
    ;;

freeze_apply)
    # R191: 原来无视返回值 — /tmp（tmpfs）满时截断暂存穿过 cmp 门，把自愈链
    # 根脚本 /data/wan2admin_init.sh 换成 0 字节空壳（除本端点/重部署外无人
    # 重写 = 蒸发即永久），端点却回「已修复固化链路」+ service_running:true
    # （uhttpd 还在跑）。失败即诚实中止 — 真身零触碰（函数内已回滚暂存）
    write_wan2admin_persist_script || err "持久启动器写入失败（/tmp 或 /data 磁盘满？）— /data/wan2admin_init.sh 未改动，固化未完成"

    mkdir -p /data/usr/bin
    if [ ! -f /data/usr/bin/wan2admin-cron.sh ]; then
        # R128: 同轮裸写收口 — [ ! -f ] 守卫意味着断电留下的半截文件永不重写，
        # cron 每分钟执行半截脚本直到重部署。同目录 tmp+mv 原子落盘（cat 失败
        # 即 ENOSPC 半截 tmp，不装）；chmod 前置可执行位无空窗
        if cat > "/data/usr/bin/wan2admin-cron.sh.tmp.$$" <<'CRONEOF'
#!/bin/sh
NOW=$(date +%s)
printf '%s\n' "$NOW" > /tmp/wan2admin_cron.last 2>/dev/null
LAST=$(cat /tmp/wan2admin_persist_check.last 2>/dev/null || echo 0)
if ! pgrep -f "uhttpd.*(0\.0\.0\.0:7777|127\.0\.0\.1:17777)" >/dev/null 2>&1 || \
   [ ! -x /etc/init.d/wan2admin ] || \
   [ "$((NOW - LAST))" -gt 300 ]; then
    [ -x /data/wan2admin_init.sh ] && /data/wan2admin_init.sh check >/dev/null 2>&1
    printf '%s\n' "$NOW" > /tmp/wan2admin_persist_check.last 2>/dev/null
fi
exit 0
CRONEOF
        then
            chmod +x "/data/usr/bin/wan2admin-cron.sh.tmp.$$" 2>/dev/null
            mv "/data/usr/bin/wan2admin-cron.sh.tmp.$$" /data/usr/bin/wan2admin-cron.sh 2>/dev/null
        fi
        rm -f "/data/usr/bin/wan2admin-cron.sh.tmp.$$"
    fi
    [ -x /data/usr/bin/wan2admin-cron.sh ] || chmod +x /data/usr/bin/wan2admin-cron.sh 2>/dev/null || true
    # R192: 落地验收 — R128 的 tmp+mv 只防半截，cat/chmod/mv 整链失败（/data
    # 闪存满）原来被 if/2>/dev/null 全吞：脚本没写上却继续把
    # 「* * * * * /data/usr/bin/wan2admin-cron.sh」注册进 crontab 并回
    # ok:true「已修复固化链路」（真 dispatch 满盘沙箱复现）。此后 crond 每
    # 分钟 exec 一个不存在的路径 — 看门狗全线死（心跳/自愈/告警/GC 均在此
    # 脚本内），freeze_get 的 cron_watchdog 却因 crontab 行在而恒 true，
    # 与 cron_age 矛盾；而 persist 启动器只注册不重建该脚本，除本端点/
    # 重部署外无人能补上。err 在 crontab 注册之前 — 死行不入表，本端点
    # 其余四步（persist/crontab/firewall/auto_start）失败时早就是同款
    # 诚实中止，唯独本步漏网。[ -x ] 同时兜住 mv 丢文件与 chmod 双双
    # 失败（可执行位没上 crond 同样跑不动）两种形态
    [ -x /data/usr/bin/wan2admin-cron.sh ] || err "看门狗脚本写入失败（/data 磁盘满？）— /data/usr/bin/wan2admin-cron.sh 未创建，crontab 未注册，固化未完成"

    mkdir -p /etc/crontabs
    if ! grep -q "wan2admin-cron" /etc/crontabs/root 2>/dev/null; then
        # R164: 追加失败回滚 + 诚实报错 — ENOSPC 下 echo >> 部分写入且原来不看
        # 退出码：半截行若已含 "wan2admin-cron" 子串则本 grep 门与 freeze_get/
        # energy_status 的自检从此恒真，看门狗永远装不上、cron 每分钟执行
        # 残缺路径，端点却回「已修复」。失败 dd 截回原长再 err
        _apw_snap /etc/crontabs/root
        _nl_guard /etc/crontabs/root
        echo "* * * * * /data/usr/bin/wan2admin-cron.sh >/dev/null 2>&1" >> /etc/crontabs/root || {
            _apw_undo
            err "crontab 写入失败（磁盘满？）— 看门狗未注册，固化未完成"
        }
        /etc/init.d/cron restart >/dev/null 2>&1 || true
    fi

    FW_PATH=$(uci -q get firewall.wan2admin.path 2>/dev/null)
    FW_ENABLED=$(uci -q get firewall.wan2admin.enabled 2>/dev/null)
    if [ "$FW_PATH" != "/data/wan2admin_init.sh" ] || [ "$FW_ENABLED" != "1" ]; then
        uci delete firewall.wan2admin 2>/dev/null || true
        uci set firewall.wan2admin=include
        uci set firewall.wan2admin.type="script"
        uci set firewall.wan2admin.path="/data/wan2admin_init.sh"
        uci set firewall.wan2admin.enabled="1"
        # R180: 原裸 commit 加 `|| true` 双重吞错 — 修前真 uci 沙箱复现全轮最恶
        # 形态：满盘下本 commit 把 /etc/config/firewall rename 成 0 字节（zone/
        # forwarding/规则全灭），destroy 释放的块恰够紧跟的 init.sh install 再
        # commit 一次，把「只剩 wan2admin include 一段」的 110 字节残文件写上
        # 真身 — 之后 freeze_get 的 firewall_include 检查全绿、面板处处显示
        # 健康，防火墙结构却已蒸发，下次 fw3 reload 即 NAT/masq 全失。守卫
        # commit + include 路径 get 回读，失败恢复真身 + revert + 诚实 err
        # （固化未完成；crontab 步骤 R164 起就是同款诚实中止）
        if ! _uccommit firewall || [ "$(uci -q get firewall.wan2admin.path 2>/dev/null)" != "/data/wan2admin_init.sh" ]; then
            _ucundo firewall
            err "firewall include 写入失败（磁盘满或 /etc 只读？）— 已回滚 /etc/config/firewall，固化未完成"
        fi
        rm -f "$_UCSNAP_T" 2>/dev/null
    fi

    if [ ! -f /data/auto_start.sh ]; then
        echo "#用于自定义需要开机启动的功能或者命令，会在开机后自动运行" > /data/auto_start.sh
    fi
    if ! grep -q "wan2admin_init.sh" /data/auto_start.sh 2>/dev/null; then
        # R164: 追加失败回滚 + 诚实报错（crontab 追加同轮同修）— 半截行含
        # "wan2admin_init.sh" 子串时 grep 门恒真、自启永远装不上却回「已修复」
        _apw_snap /data/auto_start.sh
        _nl_guard /data/auto_start.sh
        echo "/data/wan2admin_init.sh check >/dev/null 2>&1 & # wan2admin" >> /data/auto_start.sh || {
            _apw_undo
            err "auto_start.sh 写入失败（磁盘满？）— 开机自启未注册，固化未完成"
        }
    fi
    [ -x /data/auto_start.sh ] || chmod +x /data/auto_start.sh 2>/dev/null || true

    /data/wan2admin_init.sh install >/tmp/wan2admin_freeze_apply.log 2>&1 || true

    HAS_SERVICE=false
    pgrep -f "uhttpd.*(0\.0\.0\.0:7777|127\.0\.0\.1:17777)" >/dev/null 2>&1 && HAS_SERVICE=true
    out_json
    printf '{"ok":true,"msg":"已按 ShellCrash 方式修复固化链路","service_running":%s}' "$HAS_SERVICE"
    ;;

# 固化链路开关。关闭只拆开机自愈，不关当前 :7777。
freeze_set)
    VAL=$(P value)
    case "$VAL" in
        on|1|true) VAL=on ;;
        off|0|false) VAL=off ;;
        *) err "value 必须是 on 或 off" ;;
    esac
    if [ "$VAL" = "off" ]; then
        mkdir -p /data/usr
        : > /data/usr/wan2admin_persist.off
        if [ -f /data/auto_start.sh ]; then
            TMP=/tmp/wan2admin_autostart.$$
            awk '
                /^[[:space:]]*#/ { print; next }
                /wan2admin_init\.sh/ { print "# " $0; next }
                { print }
            ' /data/auto_start.sh > "$TMP" && mv "$TMP" /data/auto_start.sh
            rm -f "$TMP"
            chmod +x /data/auto_start.sh 2>/dev/null || true
        fi
        if uci -q get firewall.wan2admin.path >/dev/null 2>&1; then
            uci set firewall.wan2admin.enabled='0'
            uci commit firewall >/dev/null 2>&1 || true
        fi
        if [ -x /etc/init.d/wan2admin ]; then
            /etc/init.d/wan2admin disable >/dev/null 2>&1 || true
        fi
        out_json
        printf '{"ok":true,"enabled":false,"msg":"固化链路已关闭，当前面板仍在运行"}'
    else
        rm -f /data/usr/wan2admin_persist.off
        [ -x /data/wan2admin_init.sh ] || err "缺少 /data/wan2admin_init.sh，先点修复固化链路"
        /data/wan2admin_init.sh check >/tmp/wan2admin_freeze_apply.log 2>&1 || true
        out_json
        printf '{"ok":true,"enabled":true,"msg":"固化链路已开启"}'
    fi
    ;;

*) _SEG_HIT=0 ;;
esac; _SEG_RC=$?; [ "$_SEG_HIT" = 1 ] && exit "$_SEG_RC"
_SEG_HIT=1
case "$ACTION" in

# ============ 网络诊断 ============
diag_routes)
    out_json
    # 主路由表 + 各 mwan3 表
    MAIN=$(ip route show 2>/dev/null | jesc_n 30)
    T1=$(ip route show table 1 2>/dev/null | jesc_n 10)
    T2=$(ip route show table 3 2>/dev/null | jesc_n 10)
    RULES=$(ip rule show 2>/dev/null | jesc_n 20)
    printf '{"main":"%s","table_wan":"%s","table_wan2":"%s","rules":"%s"}' "$MAIN" "$T1" "$T2" "$RULES"
    ;;

diag_dns)
    HOST=$(P host)
    # 严格校验：只允许域名字符
    _charset_len "$HOST" 'a-zA-Z0-9.-' 1 253 || err "域名格式错"
    # R107: 白名单含 - 但 RFC 主机名不能以 - 开头 — 拒绝防其变成 nslookup 选项（参数注入）
    case "$HOST" in -*) err "域名格式错" ;; esac
    out_json
    # R221: 第三站原写死 192.168.1.1 — 本机 LAN 网关是 network.lan.ipaddr
    # （=路由器 LAN IP，DHCP 池 .5-.254、静态绑定无 .1 时，
    # .1 上无任何设备）：该站对黑洞地址恒 ~5s 超时（R173 实测口径），诊断页
    # 「网关」槽永远显示查无结果 — 全绿网络也报网关 DNS 挂。改读 uci（与
    # netif 模块 cfg_ip 同源），%%/* 兼容 CIDR 形态；_is_ip4 严校验（纯数字
    # 点分 → nslookup 参数安全 + JSON 安全字符集，免 jesc），不合格回落
    # 192.168.1.1 — 默认部署（LAN=.1）行为逐字节不变
    GW_IP=$(uci -q get network.lan.ipaddr 2>/dev/null)
    GW_IP=${GW_IP%%/*}
    _is_ip4 "$GW_IP" || GW_IP="192.168.1.1"
    # R310: 三路 nslookup（本机 / 8.8.8.8 / 网关）互不依赖，原串行 — 死服务器
    # 每路 ~5s（R173 实测），最坏 ~15s 撞前端 15s abort，用户只见超时、三槽
    # 全丢。改后台并发（wg_ping_peers R106 同款 & + 显式 PID wait），墙钟
    # Σ→max。子进程 stdout+stderr 只落本请求私有目录（绝不继承 CGI stdout，
    # 否则 uhttpd 等 EOF 挂住响应）；2>&1 同一打开文件描述（共享偏移）与原
    # 管道交错顺序一致，jesc_n 读文件 ≡ 读管道 → 响应逐字节不变。目录名挂
    # _wg_ping.* 前缀 = 复用 cron §5 既有目录 GC（CGI 被 SIGKILL 跳过 trap
    # 的残留由它收）；mkdir 失败（/tmp 满）回落原串行路径，行为同旧版
    _DD="/tmp/_wg_ping.dns.$$"
    if mkdir "$_DD" 2>/dev/null; then
        trap "rm -rf $_DD" EXIT
        nslookup "$HOST" > "$_DD/1" 2>&1 &
        _P1=$!
        nslookup "$HOST" 8.8.8.8 > "$_DD/2" 2>&1 &
        _P2=$!
        nslookup "$HOST" "$GW_IP" > "$_DD/3" 2>&1 &
        _P3=$!
        wait $_P1 $_P2 $_P3
        R1=$(jesc_n 10 < "$_DD/1")
        R2=$(jesc_n 10 < "$_DD/2")
        R3=$(jesc_n 10 < "$_DD/3")
        rm -rf "$_DD"
        trap - EXIT
    else
        # 用本机 DNS 解析
        R1=$(nslookup "$HOST" 2>&1 | jesc_n 10)
        R2=$(nslookup "$HOST" 8.8.8.8 2>&1 | jesc_n 10)
        R3=$(nslookup "$HOST" "$GW_IP" 2>&1 | jesc_n 10)
    fi
    printf '{"local":"%s","google":"%s","gateway":"%s","gateway_ip":"%s"}' "$R1" "$R2" "$R3" "$GW_IP"
    ;;

diag_ping)
    HOST=$(P host)
    _charset_len "$HOST" 'a-zA-Z0-9.-' 1 253 || err "目标格式错"
    case "$HOST" in -*) err "目标格式错" ;; esac  # R107: 防前导 - 变 ping 选项
    out_json
    R=$(ping -c 4 -W 2 "$HOST" 2>&1 | jesc_n 10)
    printf '{"result":"%s"}' "$R"
    ;;

diag_traceroute)
    HOST=$(P host)
    _charset_len "$HOST" 'a-zA-Z0-9.-' 1 253 || err "目标格式错"
    case "$HOST" in -*) err "目标格式错" ;; esac  # R107: 防前导 - 变 traceroute 选项
    out_json
    R=$(traceroute -n -w 1 -m 15 "$HOST" 2>&1 | jesc_n 20)
    printf '{"result":"%s"}' "$R"
    ;;

diag_speedtest_wan)
    # 通过 curl --interface 强制走 pppoe-wan 测速（不准但有方向感）
    # 注意：cloudflare 对 >50MB 单次请求返回 403，固定 50MB
    out_json
    WAN=$(P wan)
    case "$WAN" in wan|wan_2) ;; *) err "wan 仅支持 wan 或 wan_2" ;; esac
    IFACE="pppoe-$WAN"
    URL=$(P url)
    [ -z "$URL" ] && URL="https://speed.cloudflare.com/__down?bytes=50000000"
    # 安全：URL 白名单 — 防 SSRF / 端口扫描中继
    # 只允许 https + 知名测速主机
    _has_nl "$URL" && err "URL 不在白名单内（仅允许知名测速站）"
    echo "$URL" | grep -qE '^https?://(speed\.cloudflare\.com|fast\.com|speedtest\.tele2\.net|proof\.ovh\.net|speedtest\.ftp\.otenet\.gr)/' || \
        err "URL 不在白名单（仅允许 cloudflare/fast/tele2/ovh/otenet 测速）"
    # 8 秒上限，足以跑完 50MB（百兆线 ~5s，千兆 <1s）
    RESULT=$(curl --interface "$IFACE" -4 -s -m 8 -w "speed=%{speed_download} time=%{time_total} size=%{size_download} http=%{http_code}" -o /dev/null "$URL" 2>&1)
    # 性能：3×(grep|cut) + 独立 awk 算 mbps ≈ 7 fork → 1 awk（提取 + mbps + ok 判定一遍出）
    set -- $(printf '%s' "$RESULT" | awk '
        {
            if (match($0, /speed=[0-9]+/)) speed = substr($0, RSTART + 6, RLENGTH - 6)
            if (match($0, /size=[0-9]+/))  size  = substr($0, RSTART + 5, RLENGTH - 5)
            if (match($0, /http=[0-9]+/))  http  = substr($0, RSTART + 5, RLENGTH - 5)
        }
        END {
            speed += 0; size += 0; http += 0
            # 错误码或下载小于 100KB → 标记失败
            ok = (http == 200 && size >= 102400) ? "true" : "false"
            printf "%d %d %d %.1f %s", speed, size, http, speed * 8 / 1000000, ok
        }')
    SPEED=$1; SIZE=$2; HTTP=$3; MBPS=$4; OK=$5
    printf '{"ok":%s,"iface":"%s","speed_bps":%s,"size":%s,"mbps":%s,"http":%s,"url":"%s"}' \
        "$OK" "$IFACE" "$SPEED" "$SIZE" "$MBPS" "$HTTP" "$(echo "$URL" | jesc)"
    ;;

# 单个 WAN 的连接质量：丢包率 + RTT min/avg/max + jitter（max-min 估算）
diag_quality_wan)
    out_json
    WAN=$(P wan)
    case "$WAN" in wan|wan_2) ;; *) err "wan 仅支持 wan 或 wan_2" ;; esac
    IFACE="pppoe-$WAN"
    TARGET=$(P target)
    [ -z "$TARGET" ] && TARGET="1.1.1.1"
    # 校验目标
    _charset_len "$TARGET" 'a-zA-Z0-9.:-' 1 64 || err "目标格式错"
    case "$TARGET" in -*) err "目标格式错" ;; esac  # R107: 防前导 - 变 ping 选项
    COUNT=$(P count)
    # R110: 补 _is_num — 非数字时两个 2>/dev/null 钳位都静默假、原值直达 ping -c，
    # ping 报 usage 错却仍回 ok:true + loss 100%（proc_list LIMIT / ip_connections 同款守卫）
    _is_num "$COUNT" || COUNT=10
    [ "$COUNT" -gt 20 ] && COUNT=20
    [ "$COUNT" -lt 3 ] && COUNT=3
    PING_OUT=$(ping -I "$IFACE" -c "$COUNT" -W 2 "$TARGET" 2>&1)
    # 性能：解析原来 2×(grep|grep) + grep + 3×(awk|cut) + 2 独立 awk ≈ 14 fork → 1 awk
    # （sent/recv/rtt 提取、loss/jitter 计算、grade 判定一遍出）
    set -- $(printf '%s' "$PING_OUT" | awk '
        {
            if (match($0, /[0-9]+ packets transmitted/)) {
                v = substr($0, RSTART, RLENGTH); sub(/ .*/, "", v); sent = v
            }
            if (match($0, /[0-9]+ packets received/)) {
                v = substr($0, RSTART, RLENGTH); sub(/ .*/, "", v); recv = v
            }
            # round-trip min/avg/max = 173.419/173.825/174.147 ms
            if (match($0, /min\/avg\/max[^=]*= [0-9.\/]+/)) {
                v = substr($0, RSTART, RLENGTH); sub(/.*= /, "", v)
                n = split(v, a, "/"); mn = a[1]; av = a[2]; mx = a[3]
            }
        }
        END {
            sent += 0; recv += 0
            loss = (sent > 0) ? int((sent - recv) * 100 / sent) : 100
            if (mn == "") mn = 0
            if (av == "") av = 0
            if (mx == "") mx = 0
            jit = mx - mn
            grade = "good"
            if (loss >= 10) grade = "bad"
            else if (loss >= 2) grade = "warn"
            else if (jit > 50) grade = "warn"
            printf "%d %d %d %s %s %s %.1f %s", sent, recv, loss, mn, av, mx, jit, grade
        }')
    SENT=$1; RECV=$2; LOSS=$3; MIN=$4; AVG=$5; MAX=$6; JITTER=$7; GRADE=$8
    printf '{"ok":true,"iface":"%s","target":"%s","sent":%s,"recv":%s,"loss_pct":%s,"min_ms":%s,"avg_ms":%s,"max_ms":%s,"jitter_ms":%s,"grade":"%s"}' \
        "$IFACE" "$(echo "$TARGET" | jesc)" "$SENT" "$RECV" "$LOSS" "$MIN" "$AVG" "$MAX" "$JITTER" "$GRADE"
    ;;

*) _SEG_HIT=0 ;;
esac; _SEG_RC=$?; [ "$_SEG_HIT" = 1 ] && exit "$_SEG_RC"
_SEG_HIT=1
case "$ACTION" in

# ============ 防火墙规则查看 ============
firewall_get)
    out_json
    # 性能：原 6 次 iptables（nat PREROUTING 拉两遍）+ 5×wc + grep|head|jesc
    # ≈ 14 进程 → 5 次 iptables 顺序输出并进单 awk（计数 + DNAT 提取 + JSON 转义
    # 一遍出，nat PREROUTING 只拉一遍）= 6 进程。
    # 段间插哨兵行分段（不用 "Chain" 头 — 某表失败输出为空时后续段序会漂移），
    # 每段行数与原 per-command wc -l 逐段等值；第 3 段即 nat PREROUTING，DNAT 行
    # 截 20 条按 jesc 语义转义（\ → " → \r → \t，行间 \n 字面量）。
    { iptables -L INPUT -n 2>/dev/null;              echo "@@SEC@@"
      iptables -L FORWARD -n 2>/dev/null;            echo "@@SEC@@"
      iptables -t nat -L PREROUTING -n 2>/dev/null;  echo "@@SEC@@"
      iptables -t nat -L POSTROUTING -n 2>/dev/null; echo "@@SEC@@"
      iptables -t mangle -L PREROUTING -n 2>/dev/null
    } | awk '
        BEGIN { ORS=""; idx = 1; for (i = 1; i <= 5; i++) c[i] = 0; fwd = ""; dn = 0 }
        /^@@SEC@@$/ { idx++; next }
        { c[idx]++ }
        idx == 3 && /DNAT/ && dn < 20 {
            dn++
            l = $0
            gsub(/\\/, "\\\\", l); gsub(/"/, "\\\"", l)
            gsub(/\r/, "\\r", l);  gsub(/\t/, "\\t", l)
            # R194: busybox awk ≤1.33 把 `fwd (…)` 当函数调用（ddns_get 同修）—
            # 首条 DNAT 行即整程死亡、END 不跑 → 空 body 整卡挂
            if (dn > 1) fwd = fwd "\\n"
            fwd = fwd l
        }
        END {
            printf "{\"chains\":{\"input\":%d,\"forward\":%d,\"nat_pre\":%d,\"nat_post\":%d,\"mangle\":%d},\"port_forwards\":\"%s\"}", \
                c[1], c[2], c[3], c[4], c[5], fwd
        }
    '
    ;;



dmz_get)
    out_json
    # Xiaomi BE6500 原生 DMZ 使用 firewall.dmz (TCP) + firewall.dmzudp (UDP)。
    # 先读取原生规则，不能只检查本面板自己的 be6500_dmz section。
    TCP_TYPE=$(uci -q get firewall.dmz 2>/dev/null)
    UDP_TYPE=$(uci -q get firewall.dmzudp 2>/dev/null)
    if [ "$TCP_TYPE" = "redirect" ] || [ "$UDP_TYPE" = "redirect" ]; then
        [ "$TCP_TYPE" = "redirect" ] && [ "$UDP_TYPE" = "redirect" ] || {
            printf '{"ok":false,"error":"检测到不完整的 Xiaomi DMZ TCP/UDP 规则，拒绝自动修改"}'
            exit 0
        }
        TCP_IP=$(uci -q get firewall.dmz.dest_ip 2>/dev/null)
        UDP_IP=$(uci -q get firewall.dmzudp.dest_ip 2>/dev/null)
        TCP_ENABLED=$(uci -q get firewall.dmz.enabled 2>/dev/null)
        UDP_ENABLED=$(uci -q get firewall.dmzudp.enabled 2>/dev/null)
        TCP_SRC=$(uci -q get firewall.dmz.src 2>/dev/null)
        UDP_SRC=$(uci -q get firewall.dmzudp.src 2>/dev/null)
        TCP_DEST=$(uci -q get firewall.dmz.dest 2>/dev/null)
        UDP_DEST=$(uci -q get firewall.dmzudp.dest 2>/dev/null)
        TCP_PROTO=$(uci -q get firewall.dmz.proto 2>/dev/null)
        UDP_PROTO=$(uci -q get firewall.dmzudp.proto 2>/dev/null)
        TCP_TARGET=$(uci -q get firewall.dmz.target 2>/dev/null)
        UDP_TARGET=$(uci -q get firewall.dmzudp.target 2>/dev/null)
        [ -n "$TCP_IP" ] && [ "$TCP_IP" = "$UDP_IP" ] &&
        [ "$TCP_SRC" = "wan" ] && [ "$UDP_SRC" = "wan" ] &&
        [ "$TCP_DEST" = "lan" ] && [ "$UDP_DEST" = "lan" ] &&
        [ "$TCP_PROTO" = "tcp" ] && [ "$UDP_PROTO" = "udp" ] &&
        [ "$TCP_TARGET" = "DNAT" ] && [ "$UDP_TARGET" = "DNAT" ] || {
            printf '{"ok":false,"error":"检测到 Xiaomi DMZ 规则，但其配置不一致；为安全起见不自动修改"}'
            exit 0
        }
        if [ "$TCP_ENABLED" = "0" ] || [ "$UDP_ENABLED" = "0" ]; then
            ENABLED=false
        else
            ENABLED=true
        fi
        printf '{"supported":true,"configured":true,"enabled":%s,"ip":"%s","name":"Xiaomi DMZ","source":"xiaomi"}' \
            "$ENABLED" "$(printf '%s' "$TCP_IP" | jesc)"
        exit 0
    fi

    TYPE=$(uci -q get firewall.be6500_dmz 2>/dev/null)
    if [ "$TYPE" = "redirect" ]; then
        ENABLED=$(uci -q get firewall.be6500_dmz.enabled 2>/dev/null)
        DEST_IP=$(uci -q get firewall.be6500_dmz.dest_ip 2>/dev/null)
        NAME=$(uci -q get firewall.be6500_dmz.name 2>/dev/null)
        [ "$NAME" = "BE6500 DMZ Host" ] || { printf '{"ok":false,"error":"firewall.be6500_dmz 配置段属于其他防火墙规则，拒绝修改"}'; exit 0; }
        [ "$ENABLED" = "0" ] && ENABLED=false || ENABLED=true
        printf '{"supported":true,"configured":true,"enabled":%s,"ip":"%s","name":"%s","source":"panel"}' \
            "$ENABLED" "$(printf '%s' "$DEST_IP" | jesc)" "$(printf '%s' "$NAME" | jesc)"
    elif [ -n "$TYPE" ]; then
        printf '{"ok":false,"error":"Sekcja firewall.be6500_dmz jest zajęta przez inną konfigurację"}'
    else
        printf '{"supported":true,"configured":false,"enabled":false,"ip":"","name":"","source":"none"}'
    fi
    ;;

dmz_set)
    IP=$(P ip)
    _is_ip4 "$IP" || err "IPv4 地址无效"
    LAN_IP=$(uci -q get network.lan.ipaddr 2>/dev/null)
    LAN_MASK=$(uci -q get network.lan.netmask 2>/dev/null)
    _is_ip4 "$LAN_IP" && _is_ip4 "$LAN_MASK" || err "无法读取有效的 LAN 子网"
    printf '%s\n' "$IP" "$LAN_IP" "$LAN_MASK" | awk -F. '
        function band(a,b, r,p) {
            r=0; p=1
            while (a>0 || b>0) {
                if (a%2==1 && b%2==1) r+=p
                a=int(a/2); b=int(b/2); p*=2
            }
            return r
        }
        NR==1 { split($0,ip,"."); next }
        NR==2 { split($0,lan,"."); next }
        NR==3 {
            split($0,mask,"."); seen_zero=0; host_zero=1; host_all=1
            for (i=1;i<=4;i++) {
                for (b=7;b>=0;b--) {
                    bit=int(mask[i]/(2^b))%2
                    if (bit==0) seen_zero=1
                    else if (seen_zero) bad=1
                }
                if (band(ip[i],mask[i]) != band(lan[i],mask[i])) bad=1
                host=band(ip[i],255-mask[i])
                if (host!=0) host_zero=0
                if (host!=(255-mask[i])) host_all=0
            }
            if (bad || host_zero || host_all) exit 1
        }
        END { if (NR!=3 || bad || host_zero || host_all) exit 1 }
    ' || err "DMZ 地址必须是 LAN 子网中的有效主机地址"
    [ "$IP" != "$LAN_IP" ] || err "DMZ 地址不能与路由器 LAN 地址相同"

    # Prefer native Xiaomi DMZ rules when present; update both TCP and UDP
    # destinations in place, preserving Xiaomi's other options (including UDP !67).
    TCP_TYPE=$(uci -q get firewall.dmz 2>/dev/null)
    UDP_TYPE=$(uci -q get firewall.dmzudp 2>/dev/null)
    if [ "$TCP_TYPE" = "redirect" ] || [ "$UDP_TYPE" = "redirect" ]; then
        [ "$TCP_TYPE" = "redirect" ] && [ "$UDP_TYPE" = "redirect" ] || err "检测到不完整的 Xiaomi DMZ 规则，拒绝修改"
        [ "$(uci -q get firewall.dmz.src 2>/dev/null)" = "wan" ] &&
        [ "$(uci -q get firewall.dmz.dest 2>/dev/null)" = "lan" ] &&
        [ "$(uci -q get firewall.dmz.proto 2>/dev/null)" = "tcp" ] &&
        [ "$(uci -q get firewall.dmz.target 2>/dev/null)" = "DNAT" ] &&
        [ "$(uci -q get firewall.dmzudp.src 2>/dev/null)" = "wan" ] &&
        [ "$(uci -q get firewall.dmzudp.dest 2>/dev/null)" = "lan" ] &&
        [ "$(uci -q get firewall.dmzudp.proto 2>/dev/null)" = "udp" ] &&
        [ "$(uci -q get firewall.dmzudp.target 2>/dev/null)" = "DNAT" ] || err "Xiaomi DMZ 规则结构不符合预期，拒绝修改"
        uci set firewall.dmz.dest_ip="$IP"
        uci set firewall.dmzudp.dest_ip="$IP"
        if ! _uccommit firewall ||
           [ "$(uci -q get firewall.dmz.dest_ip 2>/dev/null)" != "$IP" ] ||
           [ "$(uci -q get firewall.dmzudp.dest_ip 2>/dev/null)" != "$IP" ]; then
            _ucundo firewall
            err "Xiaomi DMZ 保存失败，已恢复原防火墙配置"
        fi
        rm -f "$_UCSNAP_T" 2>/dev/null
        /etc/init.d/firewall reload >/dev/null 2>&1 &
        out_json
        printf '{"ok":true,"enabled":true,"ip":"%s","source":"xiaomi"}' "$IP"
        exit 0
    fi

    # Fallback for routers without Xiaomi's native DMZ sections.
    TYPE=$(uci -q get firewall.be6500_dmz 2>/dev/null)
    [ -z "$TYPE" ] || [ "$TYPE" = "redirect" ] || err "firewall.be6500_dmz 配置段已被其他规则占用"
    if [ "$TYPE" = "redirect" ] && [ "$(uci -q get firewall.be6500_dmz.name 2>/dev/null)" != "BE6500 DMZ Host" ]; then
        err "Sekcja be6500_dmz należy do innej reguły — nie zostanie zmieniona"
    fi
    uci set firewall.be6500_dmz=redirect 2>/dev/null || err "无法创建 DMZ 规则"
    uci set firewall.be6500_dmz.name='BE6500 DMZ Host'
    uci set firewall.be6500_dmz.src='wan'
    uci set firewall.be6500_dmz.dest='lan'
    uci set firewall.be6500_dmz.dest_ip="$IP"
    uci set firewall.be6500_dmz.proto='all'
    uci set firewall.be6500_dmz.family='ipv4'
    uci set firewall.be6500_dmz.target='DNAT'
    uci set firewall.be6500_dmz.reflection='0'
    uci set firewall.be6500_dmz.enabled='1'
    if ! _uccommit firewall || [ "$(uci -q get firewall.be6500_dmz.dest_ip 2>/dev/null)" != "$IP" ]; then
        _ucundo firewall
        err "DMZ 保存失败，已恢复原防火墙配置"
    fi
    rm -f "$_UCSNAP_T" 2>/dev/null
    /etc/init.d/firewall reload >/dev/null 2>&1 &
    out_json
    printf '{"ok":true,"enabled":true,"ip":"%s","source":"panel"}' "$IP"
    ;;

dmz_disable)
    TCP_TYPE=$(uci -q get firewall.dmz 2>/dev/null)
    UDP_TYPE=$(uci -q get firewall.dmzudp 2>/dev/null)
    if [ "$TCP_TYPE" = "redirect" ] || [ "$UDP_TYPE" = "redirect" ]; then
        [ "$TCP_TYPE" = "redirect" ] && [ "$UDP_TYPE" = "redirect" ] || err "检测到不完整的 Xiaomi DMZ 规则，拒绝禁用"
        [ "$(uci -q get firewall.dmz.src 2>/dev/null)" = "wan" ] &&
        [ "$(uci -q get firewall.dmz.dest 2>/dev/null)" = "lan" ] &&
        [ "$(uci -q get firewall.dmz.proto 2>/dev/null)" = "tcp" ] &&
        [ "$(uci -q get firewall.dmz.target 2>/dev/null)" = "DNAT" ] &&
        [ "$(uci -q get firewall.dmzudp.src 2>/dev/null)" = "wan" ] &&
        [ "$(uci -q get firewall.dmzudp.dest 2>/dev/null)" = "lan" ] &&
        [ "$(uci -q get firewall.dmzudp.proto 2>/dev/null)" = "udp" ] &&
        [ "$(uci -q get firewall.dmzudp.target 2>/dev/null)" = "DNAT" ] || err "Xiaomi DMZ 规则结构不符合预期，拒绝禁用"
        uci set firewall.dmz.enabled='0'
        uci set firewall.dmzudp.enabled='0'
        if ! _uccommit firewall ||
           [ "$(uci -q get firewall.dmz.enabled 2>/dev/null)" != "0" ] ||
           [ "$(uci -q get firewall.dmzudp.enabled 2>/dev/null)" != "0" ]; then
            _ucundo firewall
            err "Xiaomi DMZ 禁用失败，已恢复原防火墙配置"
        fi
        rm -f "$_UCSNAP_T" 2>/dev/null
        /etc/init.d/firewall reload >/dev/null 2>&1 &
        out_json
        printf '{"ok":true,"enabled":false,"source":"xiaomi"}'
        exit 0
    fi

    TYPE=$(uci -q get firewall.be6500_dmz 2>/dev/null)
    [ "$TYPE" = "redirect" ] || err "DMZ 尚未配置"
    [ "$(uci -q get firewall.be6500_dmz.name 2>/dev/null)" = "BE6500 DMZ Host" ] || err "该规则不属于本面板，拒绝修改"
    uci set firewall.be6500_dmz.enabled='0' 2>/dev/null || err "无法禁用 DMZ"
    if ! _uccommit firewall || [ "$(uci -q get firewall.be6500_dmz.enabled 2>/dev/null)" != "0" ]; then
        _ucundo firewall
        err "DMZ 禁用失败，已恢复原防火墙配置"
    fi
    rm -f "$_UCSNAP_T" 2>/dev/null
    /etc/init.d/firewall reload >/dev/null 2>&1 &
    out_json
    printf '{"ok":true,"enabled":false,"source":"panel"}'
    ;;

*) _SEG_HIT=0 ;;
esac; _SEG_RC=$?; [ "$_SEG_HIT" = 1 ] && exit "$_SEG_RC"
_SEG_HIT=1
case "$ACTION" in

# ============ 运维操作 ============
ops_reboot_router)
    # 极危！需要二次确认 token
    CONFIRM=$(P confirm)
    [ "$CONFIRM" != "YES_REBOOT_ROUTER" ] && err "缺少确认 token"
    out_json
    printf '{"ok":true,"msg":"路由器将在 5 秒后重启"}'
    (sleep 5; /sbin/reboot) >/dev/null 2>&1 &
    exit 0
    ;;

ops_restart_service)
    SVC=$(P service)
    case "$SVC" in
        mwan3) mwan3 restart >/dev/null 2>&1 & MSG="mwan3 重启中" ;;
        network) /etc/init.d/network reload >/dev/null 2>&1 & MSG="network reload" ;;
        dnsmasq) /etc/init.d/dnsmasq restart >/dev/null 2>&1 & MSG="dnsmasq 重启中" ;;
        firewall) /etc/init.d/firewall reload >/dev/null 2>&1 & MSG="firewall reload" ;;
        cron) /etc/init.d/cron restart >/dev/null 2>&1 & MSG="cron 重启中" ;;
        # 整段后台化（原来 & 只挂 up.sh，down.sh + sleep 同步阻塞响应 1s+）
        wg) { [ -x /data/other/wg/down.sh ] && /data/other/wg/down.sh; sleep 1
             [ -x /data/other/wg/up.sh ] && /data/other/wg/up.sh; } >/dev/null 2>&1 & MSG="WG 重启中" ;;
        *) err "未知服务: $SVC" ;;
    esac
    ok "$MSG"
    ;;

*) _SEG_HIT=0 ;;
esac; _SEG_RC=$?; [ "$_SEG_HIT" = 1 ] && exit "$_SEG_RC"
_SEG_HIT=1
case "$ACTION" in

# ============ IPv6 状态 ============
ipv6_status)
    out_json
    # 性能：3×(ifconfig|sed|head)=9 fork → 3 ifconfig + 1 awk；逐段取第一个 Global v6
    V6ADDRS=$({ ifconfig pppoe-wan 2>/dev/null;   echo '@@IF@@'
                ifconfig pppoe-wan_2 2>/dev/null; echo '@@IF@@'
                ifconfig br-lan 2>/dev/null; } | awk '
        BEGIN { idx = 0 }   # 必须显式 0：未初始化变量做数组下标是字符串 ""，END 里 got[0] 取不到
        /^@@IF@@$/ { idx++; next }
        /inet6 addr:/ && /Scope:Global/ && !(idx in got) {
            s = $0; sub(/.*inet6 addr: */, "", s); sub(/[ \/].*/, "", s)
            got[idx] = s
        }
        END { printf "%s|%s|%s", got[0], got[1], got[2] }')
    oIFS=$IFS; IFS='|'; set -- $V6ADDRS; IFS=$oIFS
    WAN_V6=${1:-}; WAN2_V6=${2:-}; LAN_V6=${3:-}
    # IPv6 默认路由
    V6_GW=$(ip -6 route show default 2>/dev/null | jesc_n 2)
    # 内网 IPv6 设备数（从 neighbor）
    # 注意：grep -c 无匹配时已输出 0 并退出 1 → `|| echo 0` 会再补一个 0 变成 "0\n0" 破 %d
    V6_NEIGH=$(ip -6 neighbor 2>/dev/null | grep -c REACHABLE)
    _is_num "$V6_NEIGH" || V6_NEIGH=0
    printf '{"wan_ipv6":"%s","wan2_ipv6":"%s","lan_ipv6":"%s","default_route":"%s","neighbors":%d}' \
        "${WAN_V6:-}" "${WAN2_V6:-}" "${LAN_V6:-}" "$V6_GW" "$V6_NEIGH"
    ;;

*) _SEG_HIT=0 ;;
esac; _SEG_RC=$?; [ "$_SEG_HIT" = 1 ] && exit "$_SEG_RC"
_SEG_HIT=1
case "$ACTION" in

# ============ 节能模式 / 服务自身控制 ============
energy_status)
    out_json
    # uhttpd 是否在跑（自己执行就肯定在跑，这里查别的）
    # 性能：set -- 分词取第一个 PID（省 head fork）
    set -- $(pgrep -f "uhttpd.*7777"); UHTTPD_PID=${1:-}
    # grep -c 无匹配输出 0 且退出 1 → `|| echo 0` 会补成 "0\n0"，让下面 [ -gt 0 ] 报 integer error
    # R152: 判据 wan2admin → wan2admin-cron，与全仓其余五处（freeze_get/freeze_apply/
    # persist/start.sh/deploy.sh）同源 — 松子串会把「0 4 * * * /etc/init.d/wan2admin
    # restart」一类用户行误计为看门狗，与 freeze_get 的 cron_watchdog 互相矛盾
    CRON_ENABLED=$(grep -c "wan2admin-cron" /etc/crontabs/root 2>/dev/null)
    _is_num "$CRON_ENABLED" || CRON_ENABLED=0
    # 性能：单 awk 替代 cat|grep|awk 三连（省 2 fork）
    RSS=$(awk '/VmRSS/{print $2; exit}' "/proc/${UHTTPD_PID:-0}/status" 2>/dev/null)
    [ "$CRON_ENABLED" -gt 0 ] && CRON_ON=true || CRON_ON=false
    printf '{"uhttpd_pid":"%s","rss_kb":%d,"cron_enabled":%s}' \
        "${UHTTPD_PID:-}" "${RSS:-0}" "$CRON_ON"
    ;;

energy_cron_toggle)
    ENABLED=$(P enabled)
    # 强校验：只接受 0 / 1（防 quote 注入到下面 sh -c 子壳）
    case "$ENABLED" in 0|1) ;; *) err "enabled 必须是 0 或 1" ;; esac
    # 🔒 共用 crash_cron 那把锁 — 都是改 /etc/crontabs/root，crashtab 编辑跟此切换并发会撕裂
    LOCK=/tmp/wan2admin_crontab.lock
    # R128: cron restart 移出锁区（crash_cron_add 本就是这个结构）— flock 命令形式
    # 的锁 fd 会被 sh -c 子树继承（沙箱实测非 CLOEXEC），init 直启的 crond 常驻
    # 抱着 fd 让 crontab 锁在 flock 退出后仍 LOCK_EX，此后 crash_cron 增删/本开关
    # 全部 -w 5 超时。exit 10 = 有变更需要 restart（禁用路径与原语义同为恒重启）
    # R152: 增删/幂等门判据 wan2admin → wan2admin-cron（安装方 freeze_apply、状态方
    # freeze_get、persist/start.sh/deploy.sh 五处同源判据）。松子串三害（真 dispatch
    # 沙箱复现）：① 停用 sed /wan2admin/d 连坐删除「0 4 * * * /etc/init.d/wan2admin
    # restart」一类只是提及 wan2admin 的用户行；② 启用被同类行满足 → 看门狗不装
    # 仍 ok:true 假成功，自愈 cron 永不注册；③ energy_status 报 cron_enabled:true
    # 而 freeze_get 同时报 cron_watchdog:false，两状态端点互相矛盾
    flock -w 5 "$LOCK" sh -c '
        if [ "'"$ENABLED"'" = "0" ]; then
            # R134: 幂等门（启用路径的 grep 门镜像）— 看门狗行本不在（另一标签页 /
            # SSH 已停用后再点、双击）时整文件重写纯磨闪存 + 恒 cron restart。
            # 行不在 = 目标态已达成，零写零 restart
            grep -q "wan2admin-cron" /etc/crontabs/root 2>/dev/null || exit 0
            # R164: sed -i → /tmp 真值 + cat 同目录 tmp + cmp 验完整 + mv —
            # busybox sed -i 对 ≤1KB 真身（musl stdio 缓冲全吞、fclose 错误被
            # 忽略）在满盘下 exit 0 清零：/etc/crontabs/root 是闪存真身且常态
            # 只有几行，一次「停用看门狗」= 用户全部定时任务蒸发（沙箱实测
            # 3 行 137B 整表清零 exit 0）还回 ok:true。任一步失败原表零触碰
            # exit 11（crash_cron_add/del 同轮同口径）
            _S=$(mktemp /tmp/.cron.snap.XXXXXX) || exit 11
            # R190: /tmp（tmpfs）满时 R164 的「/tmp 真值恒完整」前提塌方 —
            # mktemp 只占 inode 照样成功，busybox awk 对 ENOSPC 一贯 exit 0
            # 写出空/半截 _S（R163 已知形态），而下方 cmp 只互比 _S/_T 两副本、
            # 验不出快照本身残缺：空 _S 被 cat→cmp→mv 一路放行上真身 = 用户
            # 全部定时任务蒸发还回 ok:true（本轮 tmpfs 满盘沙箱逐字节复现：
            # 3 行 137B 整表清成 0 字节）。修法与全仓其余 awk 全量重写同款
            # 哨兵尾行（tmp_ok 内联 — sh -c 子壳看不到父壳函数）：尾行完整
            # 落盘 ⟹ 前文全部落盘，验完 dd 原地截掉（缩短不需新空间）
            awk "/wan2admin-cron/ { next } { print } END { print \"#WAN2ADMIN_TMP_EOF\" }" /etc/crontabs/root > "$_S" 2>/dev/null || { rm -f "$_S"; exit 11; }
            _SNSZ=$(wc -c < "$_S" 2>/dev/null)
            case "$_SNSZ" in ""|*[!0-9]*) rm -f "$_S"; exit 11 ;; esac
            if [ "$_SNSZ" -eq 19 ]; then
                [ "$(cat "$_S" 2>/dev/null)" = "#WAN2ADMIN_TMP_EOF" ] || { rm -f "$_S"; exit 11; }
            elif [ "$_SNSZ" -gt 19 ]; then
                [ "$(tail -c 20 "$_S" 2>/dev/null)" = "$(printf "\n%s" "#WAN2ADMIN_TMP_EOF")" ] || { rm -f "$_S"; exit 11; }
            else
                rm -f "$_S"; exit 11
            fi
            dd if=/dev/null of="$_S" bs=1 seek=$((_SNSZ - 19)) 2>/dev/null || { rm -f "$_S"; exit 11; }
            _T=/etc/crontabs/.root.new.$$
            cat "$_S" > "$_T" 2>/dev/null || { rm -f "$_S" "$_T"; exit 11; }
            cmp -s "$_S" "$_T" || { rm -f "$_S" "$_T"; exit 11; }
            chmod 600 "$_T" 2>/dev/null
            mv "$_T" /etc/crontabs/root || { rm -f "$_S" "$_T"; exit 11; }
            rm -f "$_S"
            exit 10
        else
            if ! grep -q "wan2admin-cron" /etc/crontabs/root 2>/dev/null; then
                # R164: 追加失败回滚（内联 _apw：sh -c 子壳看不到父壳函数）—
                # ENOSPC 下 echo >> 部分写入且原来不看退出码：半截行若已含
                # "wan2admin-cron" 子串则 grep 门从此恒真、看门狗永远装不上
                # 却每次 ok:true。先记尺寸，失败 dd 截回原长 exit 11
                _SZ=""
                [ -f /etc/crontabs/root ] && { _SZ=$(wc -c < /etc/crontabs/root 2>/dev/null); case "$_SZ" in "") _SZ="?" ;; *[!0-9]*) _SZ="?" ;; esac; }
                # R126: 内联 _nl_guard（sh -c 子壳）— 缺尾换行时看门狗行会拼进上一行
                [ -s /etc/crontabs/root ] && [ -n "$(tail -c 1 /etc/crontabs/root 2>/dev/null)" ] && echo >> /etc/crontabs/root
                echo "* * * * * /data/usr/bin/wan2admin-cron.sh >/dev/null 2>&1" >> /etc/crontabs/root || {
                    case "$_SZ" in
                        "") rm -f /etc/crontabs/root 2>/dev/null ;;
                        *[!0-9]*) ;;
                        *) dd if=/dev/null of=/etc/crontabs/root bs=1 seek="$_SZ" 2>/dev/null ;;
                    esac
                    exit 11
                }
                exit 10
            fi
        fi
    ' 2>/dev/null
    RC=$?
    # R130: flock -w 5 超时（crond/crash_cron 正占锁）exit 1 原来落进
    # 「非 10 即无变更」静默 ok:true — 前端弹「✓ cron 已停止」但看门狗行
    # 还在每分钟跑（exit 0 仅幂等路径 — R134 起 disable 也有；非 10 非 0
    # 只剩锁失败）。与 crash_cron_add/del 同口径诚实报错（沙箱持锁复现→修后报错）
    case "$RC" in
        10) /etc/init.d/cron restart >/dev/null 2>&1 & ;;
        0) ;;
        11) err "crontab 写入失败（磁盘满？）— 原表未动，看门狗状态未改" ;;
        *) err "crontab 正被其他操作占用，请稍后重试" ;;
    esac
    out_json
    printf '{"ok":true}'
    ;;

energy_uhttpd_stop)
    # 警告：执行后 web 面板关闭，需 SSH 重启
    # 安全：跟 ops_reboot_router 一致，要求二次确认 token，防 XSS 一击即停
    CONFIRM=$(P confirm)
    [ "$CONFIRM" != "YES_STOP_PANEL" ] && err "缺少确认 token"
    out_json
    # R205: msg 恢复指引对齐 R171 前端文案 — /etc/init.d/wan2admin 是易失路径
    # （小米重启清 /etc/init.d），/data/wan2admin_init.sh 才是持久恢复入口
    printf '{"ok":true,"msg":"已发送停止信号，本会话即将断开。恢复用 SSH 跑: /data/wan2admin_init.sh start"}'
    # 后台 1 秒后停掉自己
    # R205: init 缺席静默 no-op 兜底 — /etc/init.d/wan2admin 缺席/不可执行时
    # （小米重启清 /etc/init.d + write_init 暂存失败后 start_direct 直启的形态；
    # freeze_get 专设 init_present:false 状态位建模此态）原来这行 stop 整个
    # 无声失败：端点已回 ok:true、前端 1.5s 后渲染永久告别屏，uhttpd 却还在跑、
    # 「释放 1.1 MB」一字节没省（stop fail ≠ 已停止 — write fail ≠ ok:true 同族）。
    # cron 看门狗在跑时每分钟 [ ! -x $INIT ] 检查 60s 内会重建 init 掩盖此态；
    # 恰是本页文档化的「长停」流程（先停 cron 监控再停 uhttpd）把自愈关掉后必现。
    # 兜底镜像 init 脚本自身 stop_service() 的 pkill（同 pattern，is_running 同源）：
    # init 在位且 stop 生效时 1s 后 pgrep 已落空、pkill 不跑 — 正常路径行为零变化
    (sleep 1
     /etc/init.d/wan2admin stop
     sleep 1
     pgrep -f "uhttpd.*(0\.0\.0\.0:7777|127\.0\.0\.1:17777)" >/dev/null 2>&1 && { pkill -f "uhttpd.*0\.0\.0\.0:7777"; pkill -f "uhttpd.*127\.0\.0\.1:17777"; }
    ) >/dev/null 2>&1 &
    exit 0
    ;;

# ============ 端口 VLAN 配置（用户新需求）============
ports_get)
    out_json
    # 性能：单次 uci show + 单 awk 拼整个 JSON。
    # 原版跑 2 次 uci show + 每个 switch_vlan 段 4×$(uci get|jesc)（5 段 ≈ 60+ fork）→ 现在 2 fork。
    # JSON 转义仍在（unq 里 gsub）：uci 值理论可被外部 uci set 塞入 " 或 \。
    uci show network 2>/dev/null | awk -F= '
        BEGIN { q = "'\''" }
        function unq(v) {
            if (length(v) >= 2 && substr(v, 1, 1) == q && substr(v, length(v), 1) == q)
                v = substr(v, 2, length(v) - 2)
            gsub(/\\/, "\\\\", v); gsub(/"/, "\\\"", v); gsub(/\t/, " ", v); gsub(/\r/, "", v)
            # R124b: 其余控制字符 → ?（mwan3_get_ports 同轮同修）— 手改 uci
            # 值含 \x01 时裸进 JSON，VLAN 配置整页 JSON.parse 挂（沙箱复现）
            gsub(/[\001-\037]/, "?", v)
            return v
        }
        {
            key = $1
            val = substr($0, length(key) + 2)
        }
        key ~ /^network\.[^.]+$/ && val == "switch" && sname == "" {
            sname = key; sub(/^network\./, "", sname)
        }
        key ~ /^network\.@switch_vlan\[[0-9]+\]\./ {
            idx = key; sub(/^network\.@switch_vlan\[/, "", idx); sub(/\].*/, "", idx)
            fld = key; sub(/.*\]\./, "", fld)
            if (!(idx in seen)) { seen[idx] = 1; order[++n] = idx }
            v[idx "." fld] = unq(val)
        }
        key == "network.wan.ifname"   { w1 = unq(val) }
        key == "network.wan_2.ifname" { w2 = unq(val) }
        END {
            printf "{\"switch_name\":\"%s\",\"vlans\":[", unq(sname)
            for (i = 1; i <= n; i++) {
                idx = order[i]
                printf "%s{\"vid\":\"%s\",\"vlan\":\"%s\",\"ports\":\"%s\",\"device\":\"%s\"}", \
                    (i > 1 ? "," : ""), v[idx ".vid"], v[idx ".vlan"], v[idx ".ports"], v[idx ".device"]
            }
            printf "],\"wan1_ifname\":\"%s\",\"wan2_ifname\":\"%s\"}", w1, w2
        }
    '
    ;;

ports_set_vlan)
    # 修改某 switch_vlan 段的 ports 字段（如 "1 0t" 改成 "1 4 0t"）
    VID=$(P vid)
    NEW_PORTS=$(P ports)
    SAVE=$(P save)
    # 性能：内建校验替代 2 个 echo|grep 管道（省 4 fork）
    _is_num "$VID" || err "vid 须数字"
    case "$NEW_PORTS" in ''|*[!0-9\ t]*) err "ports 仅允许数字 空格 t" ;; esac
    # 找到对应的 switch_vlan 段
    FOUND=""
    for vk in $(uci show network 2>/dev/null | grep -oE "^network\.@switch_vlan\[[0-9]+\]" | sort -u); do
        [ "$(uci -q get ${vk}.vid)" = "$VID" ] && { FOUND=$vk; break; }
    done
    # R105: VID 不存在时原逻辑静默返回 ok + 空 log，前端弹空 toast 像成功了
    [ -n "$FOUND" ] || err "未找到 VID=$VID 的 switch_vlan 段"
    # R105: dry-run 不再 uci set — 原逻辑 save=0 也写 UCI 暂存区，
    # 之后任何模块执行 uci commit network 都会把这条未确认的改动一并提交；
    # 且 uci set 不 commit 不 reload 本就不改运行时，"试运行"名不副实（同 vlan_set R104 修法）
    if [ "$SAVE" = "1" ]; then
        # R134: 幂等重存门（params_set/add_port 同族）— 预填值原样点 💾 时同值
        # set 照进 staging，commit 整文件重写 /etc/config/network（固件持久区
        # 闪存，全仓最敏感配置文件）。值全等即零写直接 ok（语义零变更）
        if [ "$(uci -q get ${FOUND}.ports)" = "$NEW_PORTS" ]; then
            LOG="✓ VID=$VID 的 ports 已是 $NEW_PORTS（无变更，未重写配置）"
        else
            uci set ${FOUND}.ports="$NEW_PORTS"
            # R180: commit 满盘静默清空守卫（修前真 uci 沙箱复现：满盘下照回
            # 「✓ 已修改…已保存」，/etc/config/network 被 rename 成 0 字节 —
            # switch/lan/双 PPPoE 全灭，潜伏到下次 reload/重启即砖机）。守卫
            # commit + 目标键 get 回读，失败恢复真身/revert/诚实 err
            if ! _uccommit network || [ "$(uci -q get ${FOUND}.ports 2>/dev/null)" != "$NEW_PORTS" ]; then
                _ucundo network
                err "保存失败：/etc/config/network 提交未落盘（磁盘满或 /etc 只读？）— 已回滚原配置，请释放空间后重试"
            fi
            rm -f "$_UCSNAP_T" 2>/dev/null
            LOG="✓ 已修改 VID=$VID 的 ports 为 $NEW_PORTS（已保存，下次 network reload 生效）"
        fi
    else
        LOG="[预览] VID=$VID 的 ports 将改为 $NEW_PORTS — 点【保存】才会写入"
    fi
    out_json
    printf '{"ok":true,"log":"%s"}' "$(printf '%s' "$LOG" | jesc)"
    ;;

*) _SEG_HIT=0 ;;
esac; _SEG_RC=$?; [ "$_SEG_HIT" = 1 ] && exit "$_SEG_RC"
_SEG_HIT=1
case "$ACTION" in

# ============ Telegram 告警推送 ============
tg_config_get)
    out_json
    TG_TOKEN=$(uci -q get wan2admin.tg.token 2>/dev/null)
    TG_CHAT=$(uci -q get wan2admin.tg.chat_id 2>/dev/null)
    TG_ENABLED=$(uci -q get wan2admin.tg.enabled 2>/dev/null)
    [ "$TG_ENABLED" = "1" ] && TG_ENABLED=true || TG_ENABLED=false
    # token 脱敏：只显示前 6 位 + 末 4 位
    # 性能：原 echo|cut + echo|rev|cut|rev（7 fork）→ 纯参数扩展 0 fork
    SAFE_TOKEN=""
    if [ -n "$TG_TOKEN" ]; then
        _rest=${TG_TOKEN#??????}
        if [ "$_rest" = "$TG_TOKEN" ]; then _p6=$TG_TOKEN; else _p6=${TG_TOKEN%"$_rest"}; fi
        _l4=${TG_TOKEN#"${TG_TOKEN%????}"}
        SAFE_TOKEN="${_p6}...${_l4}"
    fi
    # jesc 防御：UCI 直写 / 旧版本残留可能含未校验字符
    SAFE_TOKEN_E=$(printf '%s' "$SAFE_TOKEN" | jesc)
    TG_CHAT_E=$(printf '%s' "${TG_CHAT:-}" | jesc)
    printf '{"enabled":%s,"token_preview":"%s","chat_id":"%s"}' "$TG_ENABLED" "$SAFE_TOKEN_E" "$TG_CHAT_E"
    ;;

tg_config_set)
    TOKEN_VAL=$(P token)
    CHAT_ID=$(P chat_id)
    ENABLED=$(P enabled)
    # 严格验证
    [ -n "$TOKEN_VAL" ] && ! _is_tgtoken "$TOKEN_VAL" && err "Telegram bot token 格式错"
    [ -n "$CHAT_ID" ] && { _cid=${CHAT_ID#-}; _is_num "$_cid" || err "chat_id 须为数字"; }
    # 白名单：enabled 只收 0/1 — 任意串（如 "1x"）会存进 uci 且被读端当 false，
    # 前端开关看似保存成功实际关闭，且脏值永久留在配置里
    [ -n "$ENABLED" ] && case "$ENABLED" in 0|1) ;; *) err "enabled 须为 0 或 1" ;; esac
    # R134: 幂等重存门（params_set alert.* 同族）— TG 卡片「确认式重存」
    # （chat_id/enabled 原样点保存，token 脱敏态不传）时全部提供值与现值
    # 全等，原来照样 set+commit 整文件重写 /etc/config/wan2admin（固件持久
    # 区闪存）。section 已建且提供的每个字段等值即零写直接 ok；任一不等/
    # section 缺席（含 config 文件缺席 — R120 建档路径）照走全路径
    _TGSAME=1
    [ "$(uci -q get wan2admin.tg 2>/dev/null)" = "settings" ] || _TGSAME=0
    [ -n "$TOKEN_VAL" ] && [ "$(uci -q get wan2admin.tg.token 2>/dev/null)" != "$TOKEN_VAL" ] && _TGSAME=0
    [ -n "$CHAT_ID" ] && [ "$(uci -q get wan2admin.tg.chat_id 2>/dev/null)" != "$CHAT_ID" ] && _TGSAME=0
    [ -n "$ENABLED" ] && [ "$(uci -q get wan2admin.tg.enabled 2>/dev/null)" != "$ENABLED" ] && _TGSAME=0
    if [ "$_TGSAME" = "1" ]; then
        out_json
        printf '{"ok":true}'
        exit 0
    fi
    # R120 确定性 bug（真 uci 沙箱复现，同 params_set alert.*）：/etc/config/wan2admin
    # 从未被创建过时 uci set/commit 全部 "Entry not found" 静默失败，端点回 {"ok":true}
    # 但 token/chat_id 根本没存上 —— 用户配完 TG 以为成功，告警永远不发。
    # uci 不会自建 config 文件，先建空文件（0600：bot token 敏感）
    # R122: `: >` 改 `true >` + 存在性校验 — `:` 特殊内建重定向失败按 POSIX
    # 直接退出 shell（2>/dev/null 兜不住），/etc 只读/磁盘满时 CGI 半途死掉
    # 回空响应（沙箱复现）。改后建不上诚实报错，不再假装保存成功
    [ -f /etc/config/wan2admin ] || { true > /etc/config/wan2admin; chmod 600 /etc/config/wan2admin; } 2>/dev/null
    [ -f /etc/config/wan2admin ] || err "无法创建 /etc/config/wan2admin（磁盘满或 /etc 只读？）"
    # R179: commit 满盘静默清空守卫（真 dispatch 沙箱复现）— uci commit 在
    # ENOSPC 下把 0 字节 tmp rename 上真身且 exit 0：旧 token/chat_id/alert
    # 阈值整文件蒸发、暂存 delta 也被 flush 清掉，原来照回 ok:true（用户
    # 以为已保存，TG 告警从此静默全哑；destroy 连旧配置一起带走）。快照 +
    # commit 后按「本次提供的每个字段」get 回读（判据与上方 _TGSAME 幂等门
    # 同源取反），失败恢复真身 + revert + 诚实 err
    _ucsnap wan2admin
    uci -q set wan2admin.tg=settings 2>/dev/null
    [ -n "$TOKEN_VAL" ] && uci set wan2admin.tg.token="$TOKEN_VAL"
    [ -n "$CHAT_ID" ] && uci set wan2admin.tg.chat_id="$CHAT_ID"
    [ -n "$ENABLED" ] && uci set wan2admin.tg.enabled="$ENABLED"
    uci commit wan2admin 2>/dev/null
    _TGOK=1
    [ "$(uci -q get wan2admin.tg 2>/dev/null)" = "settings" ] || _TGOK=0
    [ -n "$TOKEN_VAL" ] && [ "$(uci -q get wan2admin.tg.token 2>/dev/null)" != "$TOKEN_VAL" ] && _TGOK=0
    [ -n "$CHAT_ID" ] && [ "$(uci -q get wan2admin.tg.chat_id 2>/dev/null)" != "$CHAT_ID" ] && _TGOK=0
    [ -n "$ENABLED" ] && [ "$(uci -q get wan2admin.tg.enabled 2>/dev/null)" != "$ENABLED" ] && _TGOK=0
    if [ "$_TGOK" != "1" ]; then
        _ucundo wan2admin
        err "保存失败：/etc/config/wan2admin 提交未落盘（磁盘满或 /etc 只读？）— 已回滚原配置，请释放空间后重试"
    fi
    rm -f "$_UCSNAP_T" 2>/dev/null
    out_json
    printf '{"ok":true}'
    ;;

tg_test)
    out_json
    TG_TOKEN=$(uci -q get wan2admin.tg.token 2>/dev/null)
    TG_CHAT=$(uci -q get wan2admin.tg.chat_id 2>/dev/null)
    [ -z "$TG_TOKEN" ] || [ -z "$TG_CHAT" ] && err "请先填 token + chat_id"
    MSG="🤖 来自路由器管理面板的测试消息（$(date '+%H:%M:%S')）"
    RESP=$(curl -s --max-time 10 "https://api.telegram.org/bot${TG_TOKEN}/sendMessage" \
        -d "chat_id=${TG_CHAT}" \
        --data-urlencode "text=$MSG" 2>&1)
    case "$RESP" in *'"ok":true'*)
        printf '{"ok":true,"msg":"已发送，请检查 Telegram"}'
        ;;
    *)
        # 🐛 修复：原 `jesc | cut -c1-200` 在第 200 字节恰好切在转义序列中间
        # （如 \" 只剩 \）会产出非法 JSON → 先截断（printf 精度按字节，0 fork）
        # 再转义，转义序列永远完整；顺带 echo|grep 判定改内建 case（-2 fork）
        printf '{"ok":false,"error":"%s"}' "$(printf '%.200s' "$RESP" | jesc)"
        ;;
    esac
    ;;

# ============ 网络接口（只读 / Round 98）============
# 列出 UCI 配置里所有 interface section 的运行时状态 + 配置
# 完全只读：不写 uci，不动 /etc/config/network
network_interfaces)
    out_json
    # 性能：单次 uci show + 单次 awk 完成所有接口的 UCI 配置解析 + /sys 运行时数据采集
    # 原版：N 接口 × (7 uci get + 6 cat + 1 ifconfig) = ~14N forks
    # 新版：1 uci show + 1 awk = 2 forks
    _UCI_NET=$(uci show network 2>/dev/null)
    printf '{"interfaces":['
    echo "$_UCI_NET" | awk -F'[.=]' '
        # R124b: 补控制字符 → ?（\r\t 已转义/换空格，剩余 \x01-\x1f 原来裸进
        # JSON 字符串）— 手改 uci set network.wan.username 混入 \x01 时
        # JSON.parse "Bad control character" 网络接口整页挂（沙箱复现）；
        # 权威 jesc R104 起就有本段，此内嵌副本一直缺
        function jesc(s,   r) { r=s; gsub(/\\/,"\\\\",r); gsub(/"/,"\\\"",r); gsub(/\r/,"\\r",r); gsub(/\t/," ",r); gsub(/[\001-\010\013\014\016-\037]/,"?",r); return r }
        function read_sys(path,   v) { if ((getline v < path) <= 0) v=""; close(path); return v }
        # 收集所有 interface section 的属性
        /=interface$/ {
            sec = $2
            secs[sec] = 1
            next
        }
        {
            sec = $2
            if (!(sec in secs)) next
            key = $3
            val = $0; sub(/^[^=]+=/, "", val); gsub(/'"'"'/, "", val)
            if (key == "proto")    proto[sec] = val
            else if (key == "ifname")   ifname[sec] = val
            else if (key == "device")   device[sec] = val
            else if (key == "type")     iftype[sec] = val
            else if (key == "ipaddr")   ipaddr[sec] = val
            else if (key == "netmask")  netmask[sec] = val
            else if (key == "gateway")  gateway[sec] = val
            else if (key == "dns")      dns[sec] = val
            else if (key == "username") username[sec] = val
        }
        END {
            first = 1
            for (sec in secs) {
                # 确定实际接口名
                # R219: 旧式桥接口（option type bridge — 本机小米原厂固件 lan/
                # guest/miot 全是此形态，swconfig 时代语法）的 L3 设备是 netifd
                # 建的 br-<section>，不是 ifname 首个成员口：原来 lan 行拿 eth0
                # （交换机 CPU 口）读运行时数据 — actual_ip 恒空（路由器管理 IP
                # 在 br-lan 上，ifconfig eth0 无 inet）、MAC/MTU/state/累计 RX/TX
                # 全是成员口的数，与页面「实际 IP 来自运行时 ifconfig」承诺矛盾。
                # 现代 DSA 配置（option device br-lan，无 type）不受影响
                real_if = ""
                if (proto[sec] == "pppoe") real_if = "pppoe-" sec
                else if (iftype[sec] == "bridge") real_if = "br-" sec
                else {
                    real_if = ifname[sec]
                    sub(/ .*/, "", real_if)  # 取第一个
                    if (real_if == "") real_if = device[sec]
                }
                # 读运行时数据
                mac = ""; mtu = 0; state = "down"; rx = 0; tx = 0; act_ip = ""
                # 防御：real_if 来自 UCI（非 HTTP 参数，但外部 uci set 理论可写入奇怪值）。
                # 下面会把它拼进 shell 命令跑 ifconfig — 白名单字符防命令注入。
                if (real_if !~ /^[A-Za-z0-9._-]+$/) real_if = ""
                if (real_if != "") {
                    base = "/sys/class/net/" real_if
                    # 检查存在
                    test_f = base "/address"
                    if ((getline _t < test_f) > 0) {
                        mac = _t; close(test_f)
                        mtu = read_sys(base "/mtu")
                        state = read_sys(base "/operstate")
                        rx = read_sys(base "/statistics/rx_bytes")
                        tx = read_sys(base "/statistics/tx_bytes")
                        if (mtu == "") mtu = 0
                        if (state == "") state = "down"
                        if (rx == "") rx = 0
                        if (tx == "") tx = 0
                        # IP: 用 ifconfig（需要 fork，但只对有接口的）
                        cmd = "ifconfig " real_if " 2>/dev/null | sed -n \"s/.*inet addr:\\([0-9.]*\\).*/\\1/p\" | head -1"
                        cmd | getline act_ip; close(cmd)
                    } else { close(test_f) }
                }
                if (!first) printf ","
                first = 0
                printf "{\"name\":\"%s\",\"proto\":\"%s\",\"ifname\":\"%s\",\"device\":\"%s\",\"real_if\":\"%s\",\"cfg_ip\":\"%s\",\"netmask\":\"%s\",\"gateway\":\"%s\",\"dns\":\"%s\",\"username\":\"%s\",\"actual_ip\":\"%s\",\"mac\":\"%s\",\"mtu\":%s,\"state\":\"%s\",\"rx_bytes\":%s,\"tx_bytes\":%s}", \
                    jesc(sec), jesc(proto[sec]), jesc(ifname[sec]), jesc(device[sec]), jesc(real_if), \
                    jesc(ipaddr[sec]), jesc(netmask[sec]), jesc(gateway[sec]), jesc(dns[sec]), jesc(username[sec]), \
                    jesc(act_ip), jesc(mac), mtu+0, state, rx+0, tx+0
            }
        }
    '
    printf ']}'
    ;;

# ============ WiFi 状态（只读 — 小米私有 daemon，配置不动）============
wifi_status)
    out_json
    [ ! -x /usr/sbin/iw ] && err "iw 工具不存在"
    # iw dev 列出所有 phy + interface
    # 解析格式：phy#N → Interface wlX → addr/ssid/channel/txpower/type
    # 一次 iw dev 拿全部，省 fork
    IW_DEV=$(iw dev 2>/dev/null)
    # 按 phy 分组解析
    RADIOS=$(printf '%s' "$IW_DEV" | awk '
        # R124b: 补控制字符 → ?（network_interfaces 同轮同修）— SSID 是 32 字节
        # 任意串（802.11 不限字符集），含 \x01 时裸进 JSON 字符串，
        # JSON.parse "Bad control character" WiFi 整页挂（沙箱复现）
        function jesc(s,   r) { r=s; gsub(/\\/,"\\\\",r); gsub(/"/,"\\\"",r); gsub(/\r/,"\\r",r); gsub(/\t/," ",r); gsub(/[\001-\010\013\014\016-\037]/,"?",r); return r }
        BEGIN { ORS=""; phy=""; iface=""; in_iface=0; first_radio=1; first_iface=1 }
        /^phy#/ {
            # 收尾上一个 phy（修复：数组 ] 必须无条件闭合 — 空 phy 无 interface 时
            # first_iface 仍为 1，原来漏闭 ] → 输出 "interfaces":[} 破 JSON）
            if (phy != "") { if (in_iface) printf "}"; printf "]}" }
            phy = $0; sub(/^phy#/,"",phy)
            if (!first_radio) printf ","
            first_radio = 0
            printf "{\"phy\":\"%s\",\"interfaces\":[", jesc(phy)
            in_iface = 0; first_iface = 1
            next
        }
        /^[[:space:]]+Interface / {
            iface = $2
            if (in_iface) printf "}"
            if (!first_iface) printf ","
            first_iface = 0
            printf "{\"name\":\"%s\"", jesc(iface)
            in_iface = 1
            next
        }
        # R292: non-netdev wdev 块（iw dev 对无 ifname 的 wdev — P2P-device/NAN —
        # 打字面 "Unnamed/non-netdev interface"，块体同样带 addr/type/txpower 行）
        # 出现在同 phy 的 Interface 块之后时（nl80211 dump 按 wdev_list 遍历，
        # 顺序无契约），原来没有任何规则收口 in_iface：其字段行全部以重复键归并
        # 进上一个接口对象 — JSON.parse 同键取末值，AP 的 type 被 "P2P-device"
        # 覆盖 → 前端 isAp 恒假、该 AP 的关联客户端表整个不渲染，MAC/功率也被
        # 顶成 P2P device 的（busybox awk 1.36.1 电池复现三重复键）。遇块头即
        # 闭合当前接口对象并退出 in_iface（fail-safe：后续字段行零输出）；
        # 块内无 Interface 关键字，字面锚不误伤任何真接口行
        /^[[:space:]]+Unnamed\// {
            if (in_iface) { printf "}"; in_iface = 0 }
            next
        }
        in_iface {
            # 找关键字段并输出 — JSON-quoted 数据
            if ($1 == "addr")     { printf ",\"mac\":\"%s\"", jesc($2) }
            else if ($1 == "ssid") {
                # ssid 可能含空格 — 抓 $2 开始所有
                s=$0; sub(/^[[:space:]]*ssid[[:space:]]*/,"",s)
                printf ",\"ssid\":\"%s\"", jesc(s)
            }
            else if ($1 == "type")    { printf ",\"type\":\"%s\"", jesc($2) }
            else if ($1 == "channel") {
                # channel 44 (5220 MHz), width: 160 MHz, center1: 5250 MHz
                ch=$2; gsub(/[^0-9]/,"",ch)
                # freq 在括号里：(5220 MHz),
                freq=""; if (match($0, /\([0-9]+ MHz\)/)) { freq=substr($0,RSTART+1,RLENGTH-6) }
                # width
                w=""; if (match($0,/width: [0-9]+ MHz/)) { w=substr($0,RSTART+7,RLENGTH-11) }
                printf ",\"channel\":%s,\"freq_mhz\":%s,\"width_mhz\":%s", (ch?ch:0), (freq?freq:0), (w?w:0)
            }
            else if ($1 == "txpower") {
                tp=$2; sub(/\.0*$/,"",tp); gsub(/[^0-9.-]/,"",tp)
                printf ",\"txpower_dbm\":%s", (tp?tp:0)
            }
        }
        END {
            if (in_iface) printf "}"
            if (phy != "") printf "]}"
        }
    ')
    # 每个 AP 接口的客户端 (station dump) — 单独拉，因为 iw dev 不出 stations
    # 防 fork 爆炸：只对 type=AP 的接口拉 station
    AP_IFACES=$(printf '%s' "$IW_DEV" | awk '
        /^[[:space:]]+Interface / { iface=$2 }
        $1=="type" && $2=="AP" { print iface }
    ')
    STATIONS=""
    for iface in $AP_IFACES; do
        [ -z "$iface" ] && continue
        # iw 接口名校验防注入（内建 case + 长度，替代每接口 echo|grep 2 fork）
        case "$iface" in *[!a-zA-Z0-9_-]*) continue ;; esac
        [ "${#iface}" -le 16 ] || continue
        DUMP=$(iw dev "$iface" station dump 2>/dev/null)
        [ -z "$DUMP" ] && continue
        IF_STATIONS=$(printf '%s' "$DUMP" | awk -v ifn="$iface" '
            function jesc(s,   r) { r=s; gsub(/\\/,"\\\\",r); gsub(/"/,"\\\"",r); return r }
            BEGIN { ORS=""; first=1; mac="" }
            /^Station / {
                if (mac != "") { print "}" }
                if (!first) print ","
                first=0
                mac=$2
                printf "{\"iface\":\"%s\",\"mac\":\"%s\"", jesc(ifn), jesc(mac)
            }
            # R139: 锚定 $1 — /signal:/ 正则还命中 "last ack signal:-56 dBm" /
            # "avg ack signal:" 行（mt76/ath10k 等自内核 4.18 起默认上报
            # NL80211_STA_INFO_ACK_SIGNAL，本机 BE6500 正是 mt76 系）：这两行
            # $2 是 "ack" → 数字清洗成空 → 补发 ",\"signal_dbm\":0" 重复键，
            # JSON.parse 同键取末值 → 真实 -52 被 0 覆盖，WiFi 页每个客户端
            # 恒显 "0 dBm" + 最差信号色（沙箱真 dispatch 复现三重复键）。
            # 真 signal 行 iw 恒格式 "signal:  \t-52 ..."（$1 带冒号），
            # "signal avg:" 的 $1 是 "signal"（无冒号）不误伤；驱动只报
            # ack signal 无主 signal 行时改后诚实缺键（前端 ?? 显示 "?"），
            # 优于旧行为的假 0
            mac != "" && $1 == "signal:" {
                v=$2; gsub(/[^0-9.-]/,"",v); printf ",\"signal_dbm\":%s", (v?v:0)
            }
            mac != "" && /tx bitrate:/ {
                # tx bitrate: 866.7 MBit/s ...
                if (match($0,/[0-9]+\.?[0-9]* MBit/)) {
                    v=substr($0,RSTART,RLENGTH-5); printf ",\"tx_mbps\":%s", v
                }
            }
            mac != "" && /rx bitrate:/ {
                if (match($0,/[0-9]+\.?[0-9]* MBit/)) {
                    v=substr($0,RSTART,RLENGTH-5); printf ",\"rx_mbps\":%s", v
                }
            }
            mac != "" && /connected time:/ {
                v=$3; gsub(/[^0-9]/,"",v); printf ",\"connected_sec\":%s", (v?v:0)
            }
            END { if (mac != "") print "}" }
        ')
        [ -n "$IF_STATIONS" ] && STATIONS="${STATIONS:+$STATIONS,}$IF_STATIONS"
    done
    printf '{"radios":[%s],"stations":[%s]}' "$RADIOS" "$STATIONS"
    ;;

# ============ 完整 UCI 配置只读查看（脱敏密码）============
network_config_view)
    out_json
    # 脱敏 PPPoE 密码 + WiFi 预共享密钥
    C=$(uci show network 2>/dev/null | sed -E "s/(\.password=).+/\1'[REDACTED]'/; s/(\.key=).+/\1'[REDACTED]'/" | jesc)
    printf '{"config":"%s"}' "$C"
    ;;

*) _SEG_HIT=0 ;;
esac; _SEG_RC=$?; [ "$_SEG_HIT" = 1 ] && exit "$_SEG_RC"
_SEG_HIT=1
case "$ACTION" in

# ============ 错误日志查看 ============
errlog_get)
    out_json
    LOG=/tmp/wan2admin_errors.log
    if [ ! -f "$LOG" ]; then
        printf '{"entries":[]}'
        exit 0
    fi
    # 安全：每行做 JSON escape（防止日志含 " \ \r \t 破 JSON）
    # 之前 printf "%s" $0 裸传，若 cron 误写入特殊字符（如 curl 错误信息含引号）
    # 会让前端 JSON.parse 整个挂掉
    # R104: 头部逗号改 awk 内处理，去掉尾随 sed（-1 fork）
    HIST=$(tail -100 "$LOG" | awk '{
        s=$0
        gsub(/\\/, "\\\\", s)
        gsub(/"/, "\\\"", s)
        gsub(/\r/, "\\r", s)
        gsub(/\t/, "\\t", s)
        # 控制字符 (0x00-0x1F 除 \r\t) 用 ? 代替 — 防 JSON.parse 异常
        gsub(/[\001-\010\013\014\016-\037]/, "?", s)
        printf "%s{\"line\":%d,\"text\":\"%s\"}", (NR>1 ? "," : ""), NR, s
    }')
    printf '{"entries":[%s]}' "$HIST"
    ;;

*) _SEG_HIT=0 ;;
esac; _SEG_RC=$?; [ "$_SEG_HIT" = 1 ] && exit "$_SEG_RC"
_SEG_HIT=1
case "$ACTION" in

# ============ 已知设备 / 未知设备告警 ============
devices_list)
    _kdf_init
    out_json
    [ ! -f "$KNOWN_DEVICES_FILE" ] && touch "$KNOWN_DEVICES_FILE" 2>/dev/null
    # 🐛 修复：任一输入文件缺失（touch 失败 / 刚重启还没 dhcp.leases）时
    # awk 打不开文件直接退出 → 输出空 → 前端 JSON.parse 失败显示"加载失败"。
    # 缺失的换成 /dev/null，永远吐合法 JSON（空设备列表）。
    # R119: -f → -r（同 ip_connections）— 存在但不可读同样让 awk fatal，
    # 且 BEGIN 已印出 {"devices":[ 前缀，半截 JSON 更糟
    _KDF="$KNOWN_DEVICES_FILE"; [ -r "$_KDF" ] || _KDF=/dev/null
    _LEASES=/tmp/dhcp.leases;   [ -r "$_LEASES" ] || _LEASES=/dev/null
    # 性能：原版 per-device 2 个 grep + 1 个 echo + 1 个 tr + 1 个 jesc = 5 forks × 25 设备 = ~500ms
    # 现在：一遍 awk 做完 known_devices 表 + dhcp.leases join + JSON 输出
    # 安全：hostname/MAC 来自 DHCP 客户端 — 严格白名单 + JSON escape
    awk '
        # 第一遍读 .known_devices: 行格式 "MAC ALIAS..."
        FILENAME ~ /known_devices$/ {
            mac = toupper($1)
            if (mac !~ /^[0-9A-F]{2}(:[0-9A-F]{2}){5}$/) next
            known[mac] = 1
            # 取 alias = 第 2 列起
            alias = ""
            # R194: busybox awk ≤1.33 把 `alias (…)` 当函数调用（ddns_get 同修）—
            # 任一已知设备带别名即死在 BEGIN 已印 {"devices":[ 之后（半截 JSON），
            # 设备清单页整页挂
            for (i = 2; i <= NF; i++) { if (i > 2) alias = alias " "; alias = alias $i }
            aliases[mac] = alias
            next
        }
        # 第二遍读 dhcp.leases: 第 2/3/4 列 = MAC IP HOST
        {
            mac = toupper($2); ip = $3; host = $4
            if (mac !~ /^[0-9A-F]{2}(:[0-9A-F]{2}){5}$/) next
            if (ip  !~ /^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$/) next
            if (host == "*") host = ""
            # 清洗 host：仅 RFC 字符
            gsub(/[^a-zA-Z0-9._-]/, "", host)
            if (length(host) > 63) host = substr(host, 1, 63)
            # JSON escape alias（已 在 add_known 限白名单，这里兜底）
            # R119: 先剥控制字符再转义（同 wg_export_all esc() / jesc 口径）—
            # SSH 手编 known_devices 混入 \x01-\x1f 时原样进 JSON 字符串，
            # JSON.parse "Bad control character" 整页设备列表挂掉（沙箱复现）。
            # tab 天然是 awk 字段分隔符不会进 alias，其余控制字符直接删
            al = aliases[mac]
            gsub(/[\001-\037]/, "", al)
            gsub(/\\/, "\\\\", al); gsub(/"/, "\\\"", al)
            is_known = (mac in known) ? "true" : "false"
            if (is_known == "false") unknown++
            if (n++ > 0) printf ","
            printf "{\"mac\":\"%s\",\"ip\":\"%s\",\"hostname\":\"%s\",\"alias\":\"%s\",\"known\":%s}", \
                mac, ip, host, al, is_known
        }
        END {
            printf "],\"unknown_count\":%d}\n", unknown+0
        }
        BEGIN { printf "{\"devices\":[" }
    ' "$_KDF" "$_LEASES" 2>/dev/null
    ;;

devices_add_known)
    _kdf_init
    MAC=$(P mac | tr 'a-f' 'A-F')
    ALIAS=$(P alias)
    _is_mac "$MAC" || err "MAC 格式错"
    # 防 alias 注入（单 tr：-cd 白名单本身就删 \n\r，前置 tr -d 冗余；echo→printf
    # 防 BusyBox echo 对值内反斜杠序列的潜在解释）
    # R113: '\-' 在 busybox tr 里是字面 \ 和 - 两个字符（实测 1.36），白名单
    # 意外放行反斜杠（读侧 devices_list 有 \\ 转义兜底不破 JSON，但存储值
    # 与声明白名单不符）；- 放集合末尾即字面量，无需转义
    ALIAS=$(printf '%s' "$ALIAS" | tr -cd 'a-zA-Z0-9_ -')
    # 去掉旧记录
    # R114b: sed 的 /I 大小写不敏感 flag 是 GNU 扩展 — busybox sed 直接
    # "unsupported command I" 整条失败（exit 1，文件一字未动），2>/dev/null
    # 又把报错吞了 → 去重从未生效，每次改别名追加一行（读侧 last-wins 掩盖，
    # 文件只增不减）；del_known 同款更惨（整个删除按钮无声 no-op）。
    # 沙箱真实 dispatch 复现。改 awk 首列精确匹配 + toupper 保留大小写
    # 不敏感语义（老版本迁移来的 .known_devices 可能有小写 MAC，
    # cron/devices_list 读侧都是 toupper 认它们）
    # 🔒 R121: awk 全量重写 + mv 并发丢整文件级更新（10 并发实测只剩 3 条）
    kdf_lock
    # R133: 幂等重存门（R130 零变更闪存收口同族漏网）— 编辑别名对话框原样点
    # 保存 / 重复「标为已知」是真实路径：原来照样 awk 全量重写 + mv（闪存写 1）
    # 再 append 同一行（闪存写 2），语义零变更只是行序挪到末尾（沙箱 inode 级
    # 复现）。R130 cmp 门只盖「MAC 不在清单」的 rewrite 步，remove+append 成对
    # 变更绕过它。目标行已存在且该 MAC 仅此一行时零写直接 ok；大小写/别名/
    # 重复行任一不同仍走既有归一化重写。ALIAS 已过 tr 白名单无反斜杠，-v 安全
    _KLINE="$MAC${ALIAS:+ $ALIAS}"
    if [ -f "$KNOWN_DEVICES_FILE" ] && awk -v m="$MAC" -v l="$_KLINE" \
        'toupper($1) == m { c++; if ($0 != l) bad = 1 } END { exit !(c == 1 && !bad) }' \
        "$KNOWN_DEVICES_FILE" 2>/dev/null; then
        out_json
        printf '{"ok":true}'
        exit 0
    fi
    if [ -f "$KNOWN_DEVICES_FILE" ]; then
        # R130: cmp 零变更门 — 新 MAC（不在清单里）时这次重写字节全等纯磨闪存；
        # 全等才跳过 = 原文件必带尾换行（awk print 恒补 \n），下方 append 不拼行
        # R163: ① tmp_ok — ENOSPC 下 awk exit 0 写出空/半截 tmp，原「&& 链」把
        # 整份清单 mv 成空壳（全部别名蒸发）后还 append 回 ok:true，验完整才 mv；
        # ② 归一化重写失败诚实报错（写失败≠ok:true），err 在 append 之前 =
        # 清单一字未动
        awk -v m="$MAC" 'toupper($1) != m { print } END { print "#WAN2ADMIN_TMP_EOF" }' \
            "$KNOWN_DEVICES_FILE" > "${KNOWN_DEVICES_FILE}.tmp.$$" 2>/dev/null || {
            rm -f "${KNOWN_DEVICES_FILE}.tmp.$$" 2>/dev/null
            err "设备清单重写失败（读写异常）— 清单未动"
        }
        tmp_ok "${KNOWN_DEVICES_FILE}.tmp.$$" || {
            rm -f "${KNOWN_DEVICES_FILE}.tmp.$$" 2>/dev/null
            err "设备清单写入不完整（磁盘满？）— 清单未动"
        }
        if cmp -s "${KNOWN_DEVICES_FILE}.tmp.$$" "$KNOWN_DEVICES_FILE" 2>/dev/null; then
            rm -f "${KNOWN_DEVICES_FILE}.tmp.$$" 2>/dev/null
        else
            mv "${KNOWN_DEVICES_FILE}.tmp.$$" "$KNOWN_DEVICES_FILE" || {
                rm -f "${KNOWN_DEVICES_FILE}.tmp.$$" 2>/dev/null
                err "设备清单落盘失败 — 清单未动"
            }
        fi
    fi
    # R163: append 失败（满盘）原来也回 ok:true — 此时旧记录已被上方归一化
    # 重写移除，诚实报错让用户知道别名需要重存（ash 内建 echo 重定向/写失败
    # 均反映在退出码上）
    # R164: 半截回滚 — ENOSPC 下 echo >> 部分写入，R163 的 err 报了但半截行
    # （残缺 MAC/别名）留在清单里成永久幽灵条目。失败先 dd 截回原长再 err
    _apw_snap "$KNOWN_DEVICES_FILE"
    if [ -n "$ALIAS" ]; then
        echo "$MAC $ALIAS" >> "$KNOWN_DEVICES_FILE" || { _apw_undo; err "设备清单追加失败（磁盘满？）— 请重试"; }
    else
        echo "$MAC" >> "$KNOWN_DEVICES_FILE" || { _apw_undo; err "设备清单追加失败（磁盘满？）— 请重试"; }
    fi
    out_json
    printf '{"ok":true}'
    ;;

devices_del_known)
    _kdf_init
    MAC=$(P mac | tr 'a-f' 'A-F')
    # 🔥 安全：之前少了 MAC regex 校验，MAC=`.*` 会让 sed `/^.*/Id` 把整个 .known_devices 删空
    # 与 devices_add_known (line 2494) 校验保持一致
    _is_mac "$MAC" || err "MAC 格式错"
    # R114b: /I 是 GNU sed 扩展，busybox sed 报 unsupported command 整条失败
    # 且被 2>/dev/null 吞掉 → 删除是无声 no-op（回 ok:true 但设备还在清单里，
    # 沙箱真实 dispatch 复现）。同 add_known 改 awk toupper 精确匹配
    # 🔒 R121: 与 add_known 共用一把锁 — 全量重写 + mv 并发互扔更新
    kdf_lock
    if [ -f "$KNOWN_DEVICES_FILE" ]; then
        # R130: cmp 零变更门（add_known 同轮同修）— MAC 本不在清单（双击删）
        # 时跳过字节全等的闪存重写
        # R163: tmp_ok + 写失败诚实报错（add_known 同轮同修）— ENOSPC 空/半截
        # tmp 会把整份清单 mv 成空壳还回 ok:true
        awk -v m="$MAC" 'toupper($1) != m { print } END { print "#WAN2ADMIN_TMP_EOF" }' \
            "$KNOWN_DEVICES_FILE" > "${KNOWN_DEVICES_FILE}.tmp.$$" 2>/dev/null || {
            rm -f "${KNOWN_DEVICES_FILE}.tmp.$$" 2>/dev/null
            err "设备清单重写失败（读写异常）— 清单未动，设备未移除"
        }
        tmp_ok "${KNOWN_DEVICES_FILE}.tmp.$$" || {
            rm -f "${KNOWN_DEVICES_FILE}.tmp.$$" 2>/dev/null
            err "设备清单写入不完整（磁盘满？）— 清单未动，设备未移除"
        }
        if cmp -s "${KNOWN_DEVICES_FILE}.tmp.$$" "$KNOWN_DEVICES_FILE" 2>/dev/null; then
            rm -f "${KNOWN_DEVICES_FILE}.tmp.$$" 2>/dev/null
        else
            mv "${KNOWN_DEVICES_FILE}.tmp.$$" "$KNOWN_DEVICES_FILE" || {
                rm -f "${KNOWN_DEVICES_FILE}.tmp.$$" 2>/dev/null
                err "设备清单落盘失败 — 清单未动，设备未移除"
            }
        fi
    fi
    out_json
    printf '{"ok":true}'
    ;;

*) _SEG_HIT=0 ;;
esac; _SEG_RC=$?; [ "$_SEG_HIT" = 1 ] && exit "$_SEG_RC"
_SEG_HIT=1
case "$ACTION" in

# ============ 一键优化向导 ============
wizard_check)
    # 体检：扫描当前路由器配置，给出推荐
    out_json
    ISSUES=""
    SCORE=100

    # 1. mwan3 是否在跑
    if ! pgrep -f mwan3track >/dev/null; then
        ISSUES="${ISSUES:+$ISSUES,}{\"sev\":\"err\",\"msg\":\"mwan3 未运行 - 双 WAN 失效\",\"fix\":\"systemctl restart mwan3 / /etc/init.d/mwan3 restart\"}"
        SCORE=$((SCORE - 20))
    fi
    # 2. WAN 是否都 online
    if ! ifconfig pppoe-wan 2>/dev/null | grep -q "inet addr"; then
        ISSUES="${ISSUES:+$ISSUES,}{\"sev\":\"err\",\"msg\":\"WAN1 离线\",\"fix\":\"检查光猫/猫棒物理连接\"}"
        SCORE=$((SCORE - 15))
    fi
    if ! ifconfig pppoe-wan_2 2>/dev/null | grep -q "inet addr"; then
        ISSUES="${ISSUES:+$ISSUES,}{\"sev\":\"warn\",\"msg\":\"WAN2 离线（单线只用一条）\",\"fix\":\"如有第二条线，检查 VLAN 配置\"}"
        SCORE=$((SCORE - 10))
    fi

    # 3. sticky 是否启用（防 session 切线）
    if [ "$(uci -q get mwan3.default_rule.sticky)" != "1" ]; then
        ISSUES="${ISSUES:+$ISSUES,}{\"sev\":\"warn\",\"msg\":\"mwan3 未启用 sticky，长连接可能切线\",\"fix\":\"参数调整 → Sticky: 启用\"}"
        SCORE=$((SCORE - 5))
    fi

    # 4. mwan3 default policy 是不是 balanced（双线叠加）
    POL=$(uci -q get mwan3.default_rule.use_policy)
    # 安全：POL 直接拼进 ISSUES JSON 字符串 — 含 " 或 \ 时整个 wizard_check 响应
    # 变非法 JSON、体检页打不开（前端有 escapeHtml，破坏面在 JSON 层）。白名单守卫（0 fork）
    case "$POL" in *[!a-zA-Z0-9_-]*) POL='?' ;; esac
    if [ "$POL" != "balanced" ] && [ "$POL" != "wan_wanb" ] && [ "$POL" != "wanb_wan" ]; then
        ISSUES="${ISSUES:+$ISSUES,}{\"sev\":\"info\",\"msg\":\"当前 default 策略: $POL（建议 balanced 或 wan_wanb）\",\"fix\":\"参数调整 → 默认策略\"}"
    fi

    # 5. firewall.user 是否固化了
    if ! grep -q "wan2_homepods" /etc/firewall.user 2>/dev/null; then
        ISSUES="${ISSUES:+$ISSUES,}{\"sev\":\"warn\",\"msg\":\"ipset 内容未固化 - 重启会丢\",\"fix\":\"固化自动化 → 重新生成\"}"
        SCORE=$((SCORE - 10))
    fi

    # 6. 内存使用
    MEM_PCT=$(awk '/MemTotal/{t=$2}/MemAvailable/{a=$2}END{printf "%d", (t-a)*100/t}' /proc/meminfo)
    if [ "$MEM_PCT" -gt 90 ]; then
        ISSUES="${ISSUES:+$ISSUES,}{\"sev\":\"warn\",\"msg\":\"内存使用 $MEM_PCT% 偏高\",\"fix\":\"重启路由器释放，或减少容器/服务\"}"
        SCORE=$((SCORE - 5))
    fi

    # 7. NAT 连接数
    CONN=$(cat /proc/sys/net/netfilter/nf_conntrack_count 2>/dev/null || echo 0)
    MAX=$(cat /proc/sys/net/netfilter/nf_conntrack_max 2>/dev/null || echo 65536)
    if [ "$CONN" -gt $((MAX * 80 / 100)) ]; then
        ISSUES="${ISSUES:+$ISSUES,}{\"sev\":\"err\",\"msg\":\"NAT 连接数 $CONN/$MAX 接近上限\",\"fix\":\"sysctl -w net.netfilter.nf_conntrack_max=131072\"}"
        SCORE=$((SCORE - 15))
    fi

    # 8. ShellCrash 旁路是否生效
    if ! iptables -t nat -L shellcrash -n 2>/dev/null | grep -q "wan2_homepods"; then
        ISSUES="${ISSUES:+$ISSUES,}{\"sev\":\"warn\",\"msg\":\"ShellCrash 未对 wan_2 设备旁路\",\"fix\":\"mwan3 → 重新应用旁路\"}"
        SCORE=$((SCORE - 5))
    fi

    # 9. DDNS：dual-ddns 由 cron 每分钟跑一次（周期固定 60s，无常驻进程）。
    # ddns-go 已停用，旧的「检测周期偏长」不再适用；改查 cron 行在不在 —
    # 不在就不会自动更新域名（口径同 ddns_get 的 running）。
    if ! dual_ddns_cron_on; then
        ISSUES="${ISSUES:+$ISSUES,}{\"sev\":\"warn\",\"msg\":\"dual-ddns 未加入 cron，域名不会自动更新\",\"fix\":\"固化自动化 → 重新生成\"}"
        SCORE=$((SCORE - 5))
    fi

    # 10. WG keepalive
    if ! grep -q "PersistentKeepalive" /data/other/wg/wg0.conf 2>/dev/null; then
        ISSUES="${ISSUES:+$ISSUES,}{\"sev\":\"info\",\"msg\":\"WG 未配 PersistentKeepalive，NAT 后可能断连\",\"fix\":\"WG → 加 PersistentKeepalive = 25\"}"
    fi

    [ -z "$ISSUES" ] && ISSUES="{\"sev\":\"ok\",\"msg\":\"所有检查项通过 ✓\",\"fix\":\"\"}"

    LABEL="优秀"
    [ "$SCORE" -lt 90 ] && LABEL="良好"
    [ "$SCORE" -lt 70 ] && LABEL="一般"
    [ "$SCORE" -lt 50 ] && LABEL="需修复"

    printf '{"score":%d,"label":"%s","issues":[%s]}' "$SCORE" "$LABEL" "$ISSUES"
    ;;

wizard_apply_recommended)
    # 一键应用推荐配置：sticky + balanced + fallback + ddns 60s + 固化
    out_json
    LOG=""
    # R135: 幂等重applied门（R130/R134 uci commit 家族第八站）— 体检页「应用
    # 推荐配置」重复点击（体检本身就推荐这组值，已达标后再点是自然路径）
    # 原来照样 3×uci set 同值 + commit 整文件重写 /etc/config/mwan3（闪存）
    # + 无条件 mwan3 restart（全 WAN 策略路由重载，短暂断流）。三个目标值
    # 全等即零 set 零 commit 零 restart；uci get 失败（键/段缺席）回空必
    # 不等目标值 → 照走全路径。sysctl 保持无条件 — 运行时值重启即漂移
    # （/proc 写零闪存零服务扰动），幂等重设正是把漂移拉回目标态
    if [ "$(uci -q get mwan3.default_rule.use_policy)" = "balanced" ] && \
       [ "$(uci -q get mwan3.default_rule.sticky)" = "1" ] && \
       [ "$(uci -q get mwan3.default_rule.timeout)" = "600" ]; then
        WZ_CHANGED=false
        LOG="✓ 已是推荐配置（balanced + sticky 600s），无变更，未重启 mwan3\n"
    else
        WZ_CHANGED=true
        uci set mwan3.default_rule.use_policy='balanced' && LOG="${LOG}✓ 默认策略 → balanced\n"
        uci set mwan3.default_rule.sticky='1'  && LOG="${LOG}✓ Sticky 启用\n"
        uci set mwan3.default_rule.timeout='600' && LOG="${LOG}✓ Sticky 600s\n"
        # R180: commit 满盘静默清空守卫（修前真 uci 沙箱复现：满盘下 log 全绿
        # 「✓ uci commit ✓ mwan3 重启」，/etc/config/mwan3 被 rename 成 0 字节
        # + restart 空配置重载 = 双 WAN 策略全灭）。三目标值 get 回读，失败恢复
        # 真身/revert/诚实 err — 本端点 out_json 已先发不碍事（err 的 out_json
        # 幂等跳过重发头，仍输出合法 {"ok":false} JSON），验证通过才 restart
        if ! _uccommit mwan3 || \
           [ "$(uci -q get mwan3.default_rule.use_policy 2>/dev/null)" != "balanced" ] || \
           [ "$(uci -q get mwan3.default_rule.sticky 2>/dev/null)" != "1" ] || \
           [ "$(uci -q get mwan3.default_rule.timeout 2>/dev/null)" != "600" ]; then
            _ucundo mwan3
            err "应用失败：/etc/config/mwan3 提交未落盘（磁盘满或 /etc 只读？）— 已回滚原配置且未重启 mwan3"
        fi
        rm -f "$_UCSNAP_T" 2>/dev/null
        LOG="${LOG}✓ uci commit\n"
        mwan3 restart >/dev/null 2>&1 & LOG="${LOG}✓ mwan3 重启\n"
    fi
    # 增大 conntrack 上限
    sysctl -w net.netfilter.nf_conntrack_max=131072 >/dev/null 2>&1 && LOG="${LOG}✓ conntrack_max → 131072\n"
    # R112: 同 vlan_set — 字面 \n 经 jesc 双写成 \\n；printf %b 还原真换行
    printf '{"ok":true,"changed":%s,"log":"%s"}' "$WZ_CHANGED" "$(printf '%b' "$LOG" | jesc)"
    ;;

*) _SEG_HIT=0 ;;
esac; _SEG_RC=$?; [ "$_SEG_HIT" = 1 ] && exit "$_SEG_RC"
_SEG_HIT=1
case "$ACTION" in

# ============ 备份下载 ============
backup_download)
    # 安全：明文打包私钥 / PPPoE 密码 → XSS 盲发 fetch 即可外泄
    # 强制二次确认 token，防 XSS / 跨标签页盲触发
    CONFIRM=$(P confirm)
    if [ "$CONFIRM" != "YES_BACKUP" ]; then
        out_json
        printf '{"ok":false,"error":"缺少确认 token: confirm=YES_BACKUP"}'
        exit 0
    fi
    printf 'Content-Type: application/gzip\r\n'
    printf 'Content-Disposition: attachment; filename=router-backup-%s.tar.gz\r\n\r\n' "$(date +%Y%m%d-%H%M%S)"
    tar -czf - \
        /etc/config /etc/firewall.user /etc/dnsmasq.d \
        /data/other/wg/wg0.conf \
        2>/dev/null
    exit 0
    ;;

*) _SEG_HIT=0 ;;
esac; _SEG_RC=$?; [ "$_SEG_HIT" = 1 ] && exit "$_SEG_RC"
_SEG_HIT=1
case "$ACTION" in

# ============ 进程监控（on-demand，不占用资源） ============
# 设计：每次调用直接扫 /proc/[pid]/{stat,status}，不依赖 top 的可变宽列。
# 没有任何 cron / daemon / 后台线程 → 用户不开页面就 0 CPU 写入。
# 单个进程详情：完整 cmdline + status 关键字段 + 文件描述符数
proc_detail)
    out_json
    PID=$(P pid)
    _is_num "$PID" || err "pid 格式错"
    [ ! -d "/proc/$PID" ] && err "进程不存在"
    # R121: 2>/dev/null 前置 — [ -d ] 检查后进程微秒级消亡的 TOCTOU 窗口里
    # `<` 先失败会漏 stderr（同族低概率，顺手收口）
    CMDLINE=$(tr '\0' ' ' 2>/dev/null < /proc/$PID/cmdline | jesc)
    [ -z "$CMDLINE" ] && CMDLINE=$(cat /proc/$PID/comm 2>/dev/null | jesc)
    STAT=$(grep -E "^(Name|State|Pid|PPid|Threads|VmRSS|VmSize|VmData|VmStk|FDSize):" /proc/$PID/status 2>/dev/null | jesc)
    # 性能：glob + $# 内建计数替代 ls|wc|tr（3 fork → 0；proc_list Pass-1 同款手法）
    # fd 目录条目全是符号链接（可能悬空 — 被删文件的 fd），-L 判存在不追目标；
    # 无匹配时 glob 保持字面量 "*"（非符号链接）→ 归零
    set -- "/proc/$PID/fd/"*
    FDS=$#
    [ -L "$1" ] || [ -e "$1" ] || FDS=0
    EXE=$(readlink /proc/$PID/exe 2>/dev/null | jesc)
    CWD=$(readlink /proc/$PID/cwd 2>/dev/null | jesc)
    printf '{"pid":%s,"cmdline":"%s","exe":"%s","cwd":"%s","status":"%s","fd_count":%s}' \
        "$PID" "$CMDLINE" "${EXE:-?}" "${CWD:-?}" "$STAT" "${FDS:-0}"
    ;;

*) _SEG_HIT=0 ;;
esac; _SEG_RC=$?; [ "$_SEG_HIT" = 1 ] && exit "$_SEG_RC"
_SEG_HIT=1
case "$ACTION" in

# ============ IP 连接分析（on-demand） ============
# 针对单个 IP 拉 conntrack，按目的 IP / 目的端口 聚合，识别异常
# 性能：原实现把全部匹配行存 shell 变量 $CT，再 echo 8 遍走独立管道
#   （wc|tr、3×聚合链 sort|uniq|sort|awk、grep|head|grep、grep -c、
#    grep|sort|head|tr、leases 2×awk + tr|cut ≈ 30+ fork）。
#   忙设备（数千连接 = MB 级文本）每遍都是整段字符串拷贝。
#   现在 dhcp.leases + nf_conntrack 单 awk 一遍全算（top-N 在 awk 里做
#   反复取最大：唯一键 U × N 次，U~千级 N≤100，远轻于整表排序），
#   含异常标记与 hostname/MAC 清洗，整个 action 固定 1 fork、0 中间拷贝。
ip_connections)
    out_json
    IP=$(P ip)
    # 严格校验：只允许 LAN IP
    _has_nl "$IP" && err "ip 必须是内网 IP"
    echo "$IP" | grep -qE '^(192\.168\.|10\.|172\.(1[6-9]|2[0-9]|3[01])\.)[0-9.]+$' || err "ip 必须是内网 IP"
    LIMIT=$(P limit)
    _is_num "$LIMIT" || LIMIT=20
    [ "$LIMIT" -gt 100 ] 2>/dev/null && LIMIT=100
    [ "$LIMIT" -lt 1 ] 2>/dev/null && LIMIT=20

    # 缺失文件降级 /dev/null（conntrack 模块未载入 / 刚重启无租约），保证 JSON 合法
    # R119: -f → -r — 本端点整个 JSON 都在 awk END 里拼，文件存在但打不开时
    # busybox awk 直接 fatal（END 不跑）→ 空 body，前端 JSON.parse 必炸
    # （沙箱非 root 读 nf_conntrack 复现）。其余 conntrack 端点 JSON 由外层
    # shell printf 包裹，awk 失败仍合法，唯本端点结构性裸奔
    LEASES=/tmp/dhcp.leases; [ -r "$LEASES" ] || LEASES=/dev/null
    CTF=/proc/net/nf_conntrack; [ -r "$CTF" ] || CTF=/dev/null
    awk -v ip="$IP" -v lim="$LIMIT" -v lf="$LEASES" '
        # top-N 选择：从 cnt 里反复取最大，按 fmt 拼 JSON（等价原 sort -rn | head -n，
        # 含并列时 key 降序的 tie-break — 与 sort -rn 整行回退比较一致，顺序稳定）
        function topjson(cnt, keys, nk, fmt, max,   done, out, r, best, bi, i) {
            out = ""
            for (r = 0; r < max && r < nk; r++) {
                best = -1; bi = 0
                for (i = 1; i <= nk; i++)
                    if (!(i in done) && (cnt[keys[i]] > best || (cnt[keys[i]] == best && keys[i] > keys[bi]))) { best = cnt[keys[i]]; bi = i }
                if (bi == 0) break
                done[bi] = 1
                # R194: busybox awk ≤1.33 把 `out ((…))` 当函数调用（ddns_get 同修）—
                # 任何有连接的 IP 都会走进 topjson → 整程死亡、END 不跑 → 空 body
                if (r > 0) out = out ","
                out = out sprintf(fmt, keys[bi], best)
            }
            return out
        }
        BEGIN { dpre = "dst=" ip; total = 0; syn = 0 }
        FILENAME == lf {
            # dhcp.leases: $2=MAC $3=IP $4=host — 只取首条（原 awk exit 语义）
            if (!lease_done && $3 == ip) {
                lease_done = 1
                host = $4; if (host == "*") host = ""
                gsub(/[^a-zA-Z0-9._-]/, "", host); host = substr(host, 1, 63)
                mac = $2
                if (mac !~ /^[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}$/) mac = ""
            }
            next
        }
        # conntrack 行选择（原 $0 ~ "src=" ip " " 的字面等价，index 免正则元字符坑）
        index($0, "src=" ip " ") == 0 { next }
        {
            total++
            if (!($3 in proto)) pk[++pn] = $3
            proto[$3]++
            if (index($0, "SYN_SENT")) syn++
            sdone = 0; ddone = 0; qdone = 0
            for (i = 4; i <= NF; i++) {
                f = $i
                if (!sdone && f ~ /^(ESTABLISHED|TIME_WAIT|CLOSE_WAIT|SYN_SENT|SYN_RECV|FIN_WAIT|LAST_ACK)$/) {
                    if (!(f in state)) sk[++sn] = f
                    state[f]++; sdone = 1; continue
                }
                # R107 确定性 bug：nf_conntrack 里 UNREPLIED 只以 [UNREPLIED] 方括号
                # 旗标出现（UDP 流无裸状态字段），原锚定正则把 UNREPLIED 列进备选却
                # 永远匹配不到 → UDP 未回复流（恰是扫描检测最关心的）从不进 by_state。
                # 显式匹配方括号形式，去括号归桶；TCP 流裸状态先命中 sdone，不会重复计。
                if (!sdone && f == "[UNREPLIED]") {
                    if (!("UNREPLIED" in state)) sk[++sn] = "UNREPLIED"
                    state["UNREPLIED"]++; sdone = 1; continue
                }
                if (!ddone && substr(f, 1, 4) == "dst=") {
                    # R120: 精确等值跳过本机 dst（f 是完整空白分隔字段）。原 index 前缀判
                    # 让 dst=192.168.1.50 被 dst=192.168.1.5 前缀吞掉 → 查 .5 时到 .50
                    # 的 LAN 连接整条从 top_dst 消失（dport 却照计，口径自相矛盾，沙箱复现）
                    if (f != dpre) {
                        dv = substr(f, 5)
                        if (!(dv in dst)) dk[++dn] = dv
                        dst[dv]++; ddone = 1
                    }
                    continue
                }
                if (!qdone && substr(f, 1, 6) == "dport=") {
                    qv = substr(f, 7)
                    if (!(qv in dport)) qk[++qn] = qv
                    dport[qv]++; qdone = 1; continue
                }
                if (substr(f, 1, 5) == "mark=" && match(f, /^mark=[0-9]+/)) {
                    mv = substr(f, 1, RLENGTH)
                    if (!(mv in mark)) { mark[mv] = 1; mk[++mn] = mv }
                }
            }
        }
        END {
            # marks：字典序升序取前 5，空格结尾（等价原 sort -u | head -5 | tr）
            marks = ""
            for (r = 0; r < 5 && r < mn; r++) {
                best = ""; bi = 0
                for (i = 1; i <= mn; i++)
                    if (!(i in mdone) && (bi == 0 || mk[i] < best)) { best = mk[i]; bi = i }
                mdone[bi] = 1
                marks = marks best " "
            }
            wan = (marks == "") ? "?" : marks

            pj = topjson(proto, pk, pn, "{\"proto\":\"%s\",\"count\":%d}", pn)
            sj = topjson(state, sk, sn, "{\"state\":\"%s\",\"count\":%d}", sn)
            dj = topjson(dst,   dk, dn, "{\"dst\":\"%s\",\"count\":%d}",   lim)
            qj = topjson(dport, qk, qn, "{\"port\":%s,\"count\":%d}",      lim)

            maxd = 0
            for (i = 1; i <= dn; i++) if (dst[dk[i]] > maxd) maxd = dst[dk[i]]

            flags = ""
            if (total > 500)
                flags = "{\"level\":\"warn\",\"msg\":\"连接数 " total " 超过 500，可能在大量扫描或 P2P\"}"
            if (maxd > 0 && total > 50) {
                pct = int(maxd * 100 / total)
                # R194: `flags ((…))` 同族拆开（ddns_get 同修，下一处同）
                if (pct > 50) {
                    if (flags != "") flags = flags ","
                    flags = flags "{\"level\":\"info\",\"msg\":\"对单个目的 IP 的连接占 " pct "%，可能是长连接服务\"}"
                }
            }
            if (syn > 50) {
                if (flags != "") flags = flags ","
                flags = flags "{\"level\":\"warn\",\"msg\":\"SYN_SENT 半开连接 " syn " 个，疑似端口扫描\"}"
            }

            printf "{\"ip\":\"%s\",\"hostname\":\"%s\",\"mac\":\"%s\",\"total\":%d,\"wan_marks\":\"%s\",\"by_proto\":[%s],\"by_state\":[%s],\"top_dst\":[%s],\"top_dport\":[%s],\"flags\":[%s]}", \
                ip, (host == "") ? "?" : host, (mac == "") ? "?" : mac, total, wan, pj, sj, dj, qj, flags
        }
    ' "$LEASES" "$CTF" 2>/dev/null
    ;;

# 反向 DNS 批量（lazy 由前端调，最多 10 个）
ip_reverse_lookup)
    out_json
    IPS=$(P ips)
    RESULTS=""
    COUNT=0
    # BusyBox 可能没有 timeout（同 wg_get 的处理）— 之前无条件调用，缺失时所有反查静默返回 "?"
    TMO=""
    command -v timeout >/dev/null 2>&1 && TMO="timeout 2"
    # 性能：单 awk 完成 逗号拆分 + 限 10 个 + IPv4 严格校验
    # （替代 echo|tr|head + 每 IP echo|grep ≈ 23 fork/批）
    VALID_IPS=$(printf '%s' "$IPS" | awk -F',' '{
        for (i = 1; i <= NF && n < 10; i++)
            if ($i ~ /^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$/) { printf "%s ", $i; n++ }
    }')
    # R310: 最多 10 个 `timeout 2 nslookup` 原串行 — 无 PTR / 黑洞 DNS 时每个
    # 吃满 2s（无 timeout 时是 busybox nslookup 自身更长的超时），10 个一批
    # ≥20s 必撞前端默认 15s abort（app.js 两处 10-IP 批调用），整批全丢、
    # 设备表永远显示不出主机名。改后台并发（≤10，VALID_IPS 已由 awk 限 10，
    # 无需再分批）+ 显式 PID wait，墙钟 Σ→max。结果按输入序号落私有目录
    # 文件 1..N（不用 IP 作文件名 — 重复 IP 也各占一槽，与原逐个输出一致），
    # 再由单个 awk 按 ARGV 顺序逐文件取首个匹配（与原 awk 的「首匹配即
    # exit」同语义，空文件/无匹配 → ?），每 IP 省掉 $() 子壳 + awk 两个进程。
    # 提取/转义规则与原 awk 逐字相同；输出 JSON 逐字节不变。目录挂 _wg_ping.*
    # 前缀复用 cron §5 既有目录 GC；mkdir 失败（/tmp 满）回落原串行路径
    _RD="/tmp/_wg_ping.rdns.$$"
    if [ -n "$VALID_IPS" ] && mkdir "$_RD" 2>/dev/null; then
        trap "rm -rf $_RD" EXIT
        _PIDS=""
        _FILES=""
        for ip in $VALID_IPS; do
            COUNT=$((COUNT + 1))
            $TMO nslookup "$ip" > "$_RD/$COUNT" 2>/dev/null &
            _PIDS="$_PIDS $!"
            _FILES="$_FILES $_RD/$COUNT"
        done
        wait $_PIDS
        # IP 与文件一一对应：ips 走 -v 传入（纯数字点分，已过白名单），
        # 文件路径由本进程拼出（PID + 序号），均无空白 → 分词安全
        RESULTS=$(awk -v ips="$VALID_IPS" '
            /name = |Name:/ {
                if (FILENAME in got) next
                n = $NF
                sub(/\.$/, "", n); gsub(/\r/, "", n)
                gsub(/\\/, "\\\\", n); gsub(/"/, "\\\"", n)
                # R110: 裸控制字符 → ?（R104 同族）— PTR 记录内容由对端 DNS 持有者
                # 决定，塞 0x01-0x1F 会让整批 JSON.parse 挂掉（\r\t\n 已被上面/字段分隔排除）
                gsub(/[\001-\037]/, "?", n)
                got[FILENAME] = n
            }
            END {
                split(ips, ip, " ")
                for (i = 1; i < ARGC; i++) {
                    n = (ARGV[i] in got) ? got[ARGV[i]] : ""
                    if (n == "") n = "?"
                    printf "%s{\"ip\":\"%s\",\"name\":\"%s\"}", (i > 1 ? "," : ""), ip[i], n
                }
            }' $_FILES 2>/dev/null)
        rm -rf "$_RD"
        trap - EXIT
    else
    for ip in $VALID_IPS; do
        # 性能：grep|head|awk|sed|jesc（5 fork/IP）→ 单 awk 提取 + 去尾点 + JSON 转义
        # （name 是 awk 单字段，天然无空白/换行；\r 防御性清掉）
        NAME=$($TMO nslookup "$ip" 2>/dev/null | awk '
            /name = |Name:/ {
                n = $NF
                sub(/\.$/, "", n); gsub(/\r/, "", n)
                gsub(/\\/, "\\\\", n); gsub(/"/, "\\\"", n)
                # R110: 裸控制字符 → ?（R104 同族）— PTR 记录内容由对端 DNS 持有者
                # 决定，塞 0x01-0x1F 会让整批 JSON.parse 挂掉（\r\t\n 已被上面/字段分隔排除）
                gsub(/[\001-\037]/, "?", n)
                print n; exit
            }')
        [ -z "$NAME" ] && NAME="?"
        RESULTS="${RESULTS:+$RESULTS,}{\"ip\":\"$ip\",\"name\":\"$NAME\"}"
        COUNT=$((COUNT + 1))
    done
    fi
    printf '{"results":[%s],"count":%s}' "$RESULTS" "$COUNT"
    ;;

# ============ 默认 ============
*)
    out_json
    # 截断 + jesc — 防止巨型 action 名字反射放大 + 防止控制字符破 JSON
    # printf 精度截断与 cut -c1-64 同为字节语义（省 1 fork）；先截后转义保证转义序列完整
    SAFE_ACTION=$(printf '%.64s' "$ACTION" | jesc)
    printf '{"ok":false,"error":"未知 action: %s"}' "$SAFE_ACTION"
    ;;

esac
