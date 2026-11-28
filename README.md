# ipredirector

轻量级三层（L3 TUN）公网 IP 透传工具（纯 Go 标准库零依赖，AES-256-GCM 加密隧道）。

## 工作原理

- **服务端（云服务器 `203.0.113.10`）**：
  - 监听冷门端口（默认 TCP `38492`），创建虚拟网卡 `ipr0`。
  - 客户端认证接入后，通过 `iptables` 将公网 IP 除排除端口（默认 `22` 与 `38492`）外的**全部 TCP / UDP / ICMP 流量**经由加密隧道路由至客户端；客户端断开时自动撤销转发规则。
- **客户端（本地 Linux）**：
  - 使用 `SO_MARK` + 策略路由保证隧道本身始终走物理网卡直连服务器、不产生路由环路。
  - 连接成功后自动在本地虚拟网卡 `ipr0` 上直接绑定公网 IP `203.0.113.10/32`，并配置源地址策略路由（table `246`）。
  - 本地 Linux 可直接感知并绑定该公网 IP（如 `ip a` 可见 `203.0.113.10/32`，任意监听 `0.0.0.0` 或 `203.0.113.10` 的服务均可直接接收公网访问，`curl --interface 203.0.113.10 https://api.ipify.org` 出口即为该公网 IP），且不影响本机正常上网流量。

## 编译

```bash
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o ipr-server ./cmd/server
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o ipr-client ./cmd/client
```

## 运行

### 服务端（需 root / `CAP_NET_ADMIN`）
```bash
sudo ./ipr-server -listen :38492 -token change-me-token -public-ip 203.0.113.10 -iface ens3
```

### 客户端（本地 Linux，需 root）
```bash
sudo ./ipr-client -server 203.0.113.10:38492 -token change-me-token
```

退出时按 `Ctrl+C`，程序会自动恢复本地路由表与虚拟网卡；如需手动清理可执行：
```bash
sudo ./ipr-client -cleanup
```

## 开源协议

本项目基于 [GNU General Public License v3.0 (GPL-3.0)](LICENSE) 开源。

