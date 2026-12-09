# Loaded by topo.sh. Compare the default path with each family in isolation.
measure_dual_stack() {
  local v4_ms="$1" v6_ms="$2" mode="$3" rc=0
  [[ $v4_ms =~ ^[0-9]+$ && $v6_ms =~ ^[0-9]+$ ]] || die "延迟须为非负整数毫秒"
  [[ $mode == auto || $mode == ipv4 || $mode == ipv6 ]] || die "模式须为 auto、ipv4 或 ipv6"
  ART_DIR=$(mktemp -d "$STATE_DIR/run-dual-stack.XXXXXX") || return 1
  trap 'sweep' EXIT
  cmd_up v6-pair-direct >&2 || return 1
  source "$TOPO_DIR/suites.sh"

  local node router port
  for node in a b; do
    router=$(nat_num_of "$(reg_field "$node" 2)")
    port=$(reg_field "$node" 5)
    # Shape peer UDP at the receiving router's WAN link. Control plane, Relay and STUN
    # traffic use different destination ports and stay in the unshaped third band.
    ip netns exec "$WAN_NS" tc qdisc add dev "p-nat$router" root handle 1: prio bands 3 \
      priomap 2 2 2 2 2 2 2 2 2 2 2 2 2 2 2 2 || return 1
    ip netns exec "$WAN_NS" tc qdisc add dev "p-nat$router" parent 1:1 handle 10: netem delay "${v4_ms}ms" || return 1
    ip netns exec "$WAN_NS" tc qdisc add dev "p-nat$router" parent 1:2 handle 20: netem delay "${v6_ms}ms" || return 1
    ip netns exec "$WAN_NS" nft -f - <<NFT || return 1
table netdev hz_measure_$router {
  chain egress {
    type filter hook egress device "p-nat$router" priority 0;
    ip protocol udp udp dport $port meta priority set 1:1
    meta protocol ip6 meta l4proto udp udp dport $HZ_WG_PORT meta priority set 1:2
  }
}
NFT

    if [[ $mode == ipv4 ]]; then
      # Isolate the v4 measurement without advertising an unusable v6 candidate.
      ip -n "$(node_ns "$node")" -6 addr flush dev eth0 scope global || return 1
    elif [[ $mode == ipv6 ]]; then
      # Keep IPv4 control plane and STUN reachable while excluding IPv4 peer traffic.
      ip netns exec "hz-nat$router" nft add table ip hz_measure || return 1
      ip netns exec "hz-nat$router" nft add chain ip hz_measure forward \
        '{ type filter hook forward priority -10; policy accept; }' || return 1
      ip netns exec "hz-nat$router" nft add rule ip hz_measure forward \
        iifname '"wan0"' udp dport "$HZ_WG_PORT" counter drop || return 1
    fi
  done

  python3 "$TOPO_DIR/dual_stack.py" "$BIN_DIR/hz" "$ART_DIR" "$v4_ms" "$v6_ms" "$mode" \
    > "$ART_DIR/measurement.json" &
  local measurement=$!
  if start_pair_with_relay a b >&2; then
    wait "$measurement" || rc=$?
  else
    kill "$measurement" 2>/dev/null || true
    wait "$measurement" 2>/dev/null || true
    rc=1
  fi
  cat "$ART_DIR/measurement.json"
  if (( rc != 0 )); then dump_forensics >&2; fi
  return "$rc"
}
