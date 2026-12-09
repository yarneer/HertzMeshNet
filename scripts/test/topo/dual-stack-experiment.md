# 双栈 Direct Path 延迟对照（#116）

在已有的 `v6-pair-direct` 拓扑中，IPv4 走两种锥形 NAT，IPv6 走独立的路由网段。每个方向在接收侧 WAN 链路用 `tc netem` 给对端 UDP 注入指定延迟。Coordination Server、Relay 和 STUN 流量不经过这两个队列。

## 复跑

从仓库根目录执行。每次运行使用独立容器和临时拓扑，需要支持 network namespace、nftables netdev egress 和 netem 的 Linux 内核。下列命令复用 Cargo 缓存，并在每次开始整组实验前从当前源码构建。

```bash
docker build -t hertzmesh-topo:latest -f scripts/test/Dockerfile.topo scripts/test
docker run --rm -v "$PWD:/src:ro" -v hz-topo-cargo:/usr/local/cargo/registry \
  -v hz-topo-target:/target -e CARGO_TARGET_DIR=/target -w /src hertzmesh-topo:latest \
  cargo build --locked --release -p hz-coord -p hz-relay -p hzd -p hz

for pair in 5:45 45:5 10:9; do
  for mode in auto ipv4 ipv6; do
    docker run --rm --privileged -v "$PWD:/src:ro" -v hz-topo-target:/target:ro \
      -e HZ_TOPO_BIN_DIR=/target/release -w /src hertzmesh-topo:latest \
      bash scripts/test/topo/topo.sh measure-dual-stack "${pair%:*}" "${pair#*:}" "$mode" \
      > "${pair/:/-}-$mode.json"
  done
  python3 scripts/test/topo/dual_stack.py compare \
    "${pair/:/-}-ipv4.json" "${pair/:/-}-ipv6.json"
done
```

`auto` 记录现有选路。`ipv4` 在启动节点前移除 eth0 的全局 IPv6 地址，保留隧道内的 ULA。`ipv6` 只阻断 IPv4 对端 UDP。第一次观察到双方都有候选后，按节点记录首次观察到 Direct 的相对时间。节点也可能在这一基准时刻之前报告 Direct。状态约每 200 ms 采样一次，测得的切换次数是下界。

连通后每方向先预热 15 个 ICMPv6 包，再以 200 ms 间隔采集 30 个包。结果包括中位数、最近秩 P95、丢包、节点报告的外层端点，以及采样期间各族队列发往网关的对端 UDP 包数。队列计数用于交叉确认真正经过的地址族。没有注入随机抖动或丢包。

候选策略在回放中比较同一延迟配置下各族的实测样本。每 10 个探测为一个窗口，先比较丢包数，丢包数相同时比较中位数。IPv4 的中位数须比 IPv6 低 5 ms 以上 才获得该窗口的偏好。连续三个窗口同意才切换。按当前采样间隔约为 6 秒。5 ms 和三个窗口是用于检验明显差异与接近场景的实验参数。回放使用独立运行的探测结果，可估计被选路径的 RTT，实际上线仍需测并发候选探测的开销、丢包下的行为及跨网络收益。

## 实测

基于 `1a5bb14` 构建，在同一台 Docker 主机上对每个配置运行一次。表中方向顺序为 A→B / B→A，各方向收到 30/30 个测量包。地址族由 WAN 队列计数确认。

| 注入单程 IPv4 / IPv6（ms） | 模式 | 实际地址族 | A→B RTT 中位数 / P95（ms） | B→A RTT 中位数 / P95（ms） | 首次 Direct A / B（ms） | 观测到的切换 A / B |
| --- | --- | --- | --- | --- | --- | --- |
| 5 / 45 | auto | ipv6 | 92.3 / 97.5 | 92.3 / 96.0 | 0 / 752 | 0 / 0 |
| 5 / 45 | ipv4 | ipv4 | 13.3 / 23.5 | 13.3 / 19.3 | 252 / 750 | 0 / 0 |
| 5 / 45 | ipv6 | ipv6 | 93.0 / 103.0 | 93.1 / 98.3 | 7318 / 7990 | 0 / 0 |
| 45 / 5 | auto | ipv4 | 92.7 / 95.3 | 92.5 / 94.6 | 226 / 0 | 0 / 0 |
| 45 / 5 | ipv4 | ipv4 | 93.8 / 105.0 | 94.3 / 103.0 | 502 / 1001 | 0 / 0 |
| 45 / 5 | ipv6 | ipv6 | 12.8 / 14.8 | 13.4 / 14.8 | 7334 / 8005 | 0 / 0 |
| 10 / 9 | auto | ipv6 | 20.6 / 22.2 | 20.2 / 23.5 | 0 / 0 | 0 / 0 |
| 10 / 9 | ipv4 | ipv4 | 23.6 / 29.1 | 23.0 / 28.9 | 0 / 0 | 0 / 0 |
| 10 / 9 | ipv6 | ipv6 | 20.8 / 23.5 | 20.9 / 23.1 | 7380 / 8096 | 0 / 0 |

回放从 IPv6 开始。两端在 IPv4 更快的配置中各切换一次，另外两组维持 IPv6。用反向配置的实测窗口交替回放时，单个异常窗口不触发切换，连续三个窗口触发切换。实际 WAN 转发由默认策略或单族隔离产生，回放只计算选路决策。

默认策略在两组明显差异的最终运行中都选到了较慢路径。IPv6 更快的配置在前一次运行里也曾选中 IPv6，说明默认选路结果会随运行变化。接近场景默认已走 IPv6。结果支持进一步评估实测选路，发布策略应等并发探测和真实网络验证后再定。
