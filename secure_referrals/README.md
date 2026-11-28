# secure_referrals — 安全的 ldap3 referral 追踪层

`ldap3` 在收到 referral 时会自动连过去，但默认的 `allowed_referral_hosts`
是 `[('*', True)]`：任何目标都能收到原连接的简单绑定密码、SASL 凭据和客户端
证书私钥；原连接走 LDAPS 时，referral 里的 `ldap://` 目标还会退化成明文。

这个包在**不改动 ldap3 源码**的前提下，于现有 referral 追踪链上叠加一层安全
策略，提供 `SecureServer` / `SecureConnection` 两个可直接替换的入口。

## 安全策略

### 1. 凭据传播默认关闭

`allowed_referral_hosts` 不填（`None`）时：

- referral 仍然可以被跟随，但新连接**只能匿名绑定**；
- 原连接的 `user`、`password`、SASL 机制与凭据、客户端证书和私钥都不会出现在
  新连接里。

只有显式配置的条目才能收到凭据：

| 配置 | 效果 |
| --- | --- |
| 不填（`None`） | 任意主机可跟随，仅匿名 |
| `[('*', True)]` | 任意主机都可携带凭据（显式知情后才使用） |
| `[('*', False)]` | 任意主机可跟随，仅匿名 |
| `[('host.example', True)]` | 仅该主机可携带凭据，其余主机被拒绝 |
| `[('host.example', False)]` | 该主机可跟随但仅匿名 |

- 主机名匹配**不区分大小写**；精确主机名条目优先于 `'*'` 通配条目。
- 端口与 scheme 仍按 LDAP URI（RFC 4516）本身解析，无端口时回退到父连接端口或
  636/389。
- 使用显式白名单时，未列出的目标直接拒绝（不会被静默跟随）。

### 2. TLS 不允许降级

当父连接处于 TLS 保护（LDAPS 或已成功 StartTLS）时：

- 目标是 `ldaps://`：直接走 LDAPS；
- 目标是 `ldap://`：必须先成功完成 StartTLS，**之后才允许绑定**；
- StartTLS 失败则抛出 `ReferralTLSError`，绝不回退到明文绑定；
- 父连接本身是明文时，不强制目标加密（与原连接保护级别一致）。

### 3. 追踪链上限与循环检测

- 同一条 referral 追踪链**最多 5 跳**（`MAX_REFERRAL_HOPS`，可在 `ReferralPolicy`
  构造时覆盖）。
- 目标按解析后的 `(host, port, scheme)` 标识，主机名归一化为小写；同一目标第二
  次出现立即抛出 `ReferralLoopError`。
- 每次顶层操作开始一条新链，操作结束自动回收；嵌套 referral 连接共享同一条链。

### 4. 多候选不互相阻塞

一次响应包含多个 referral URI 时：

- 被策略拒绝的候选会被记录原因并跳过，不影响后面可用的候选；
- 候选的连接/绑定/StartTLS 失败同样会尝试下一个候选；
- 所有候选都不可用时抛出 `ReferralTargetDeniedError` 或
  `ReferralConnectionError`（均为 `ldap3.LDAPReferralError` 的子类），**绝不会
  静默改连原服务器**。

### 5. 凭据感知的连接缓存

`use_referral_cache=True` 时，referral 连接缓存键包含四个维度：

```
(目标 host/port/scheme, 凭据指纹, TLS 方式, 是否携带凭据)
```

- 凭据指纹覆盖 user、password、认证方式、SASL 机制/凭据、客户端证书与私钥路径；
- 因此匿名连接与认证连接、不同身份、LDAPS 与 StartTLS 之间都不会误复用；
- `rebind()` / `bind()` 改变任何凭据后，已认证的缓存连接会被关闭并清空；
- `unbind()` 会一并清理缓存的 referral 连接。

### 6. 分页搜索的手工 referral 路径

ldap3 的分页搜索会关闭自动 referral 并手工跟随。`secure_paged_search()` 走同一套
策略判断；当所有候选被拒绝时抛出 `LDAPReferralError`，而不是拿到空连接后继续
调用导致崩溃。

## 安装

包位于仓库内的 `secure_referrals/` 目录，依赖已安装的 `ldap3`（及其 `pyasn1`、
`pycryptodomex` 依赖）。直接把该目录放到 `PYTHONPATH` 或同一工作目录即可导入。

## 用法

### 基本替换

```python
from ldap3 import SIMPLE, Tls
from secure_referrals import SecureServer, SecureConnection

# 不填 allowed_referral_hosts：referral 可跟随，但只匿名，凭据不外泄
server = SecureServer('directory.corp.example.com')
conn = SecureConnection(server, user='cn=svc,dc=corp,dc=example,dc=com',
                        password='secret', authentication=SIMPLE)
conn.bind()
conn.search('dc=corp,dc=example,dc=com', '(objectClass=person)')
```

### 显式信任某个目标并允许携带凭据

```python
server = SecureServer(
    'directory.corp.example.com',
    allowed_referral_hosts=[
        ('replica.corp.example.com', True),   # 精确主机，可带凭据
        ('partner.example.com', False),       # 可跟随，但仅匿名
    ],
)
```

### 全局显式放行（等价于了解风险后的旧默认值）

```python
server = SecureServer('directory.corp.example.com',
                      allowed_referral_hosts=[('*', True)])
```

### LDAPS 与客户端证书

```python
tls = Tls(local_private_key_file='/etc/ldap/client.key',
          local_certificate_file='/etc/ldap/client.crt')
server = SecureServer('directory.corp.example.com', use_ssl=True, tls=tls,
                      allowed_referral_hosts=[('replica.corp.example.com', True)])
```

只有被显式信任（条目为 `True`）的目标才会收到客户端证书与私钥；匿名目标即使走
LDAPS/StartTLS 也不会携带它们。

### 启用 referral 连接缓存

```python
conn = SecureConnection(server, user=user, password=password,
                        authentication=SIMPLE, use_referral_cache=True)
# rebind 换凭据后，旧的已认证 referral 缓存会自动失效
conn.rebind(user='cn=other', password='new-secret')
```

### 安全分页搜索

```python
from secure_referrals import secure_paged_search

for entry in secure_paged_search(conn, 'dc=corp,dc=example,dc=com',
                                 '(objectClass=person)', paged_size=500):
    process(entry)
```

### 异常处理

```python
from ldap3.core.exceptions import LDAPReferralError
from secure_referrals import (
    ReferralTargetDeniedError,   # 显式白名单未命中 / URI 不可用
    ReferralLoopError,           # 同一目标重复出现
    ReferralLimitExceededError,  # 超过 5 跳
    ReferralTLSError,            # TLS 降级或 StartTLS 失败
    ReferralConnectionError,     # 所有候选连接/绑定失败
)
```

所有自定义异常都继承自 `LDAPReferralError`，现有 `except LDAPReferralError`
代码无需修改即可继续工作。每条链的候选判定记录可通过
`connection.strategy.chain_errors` 查看（`(uri, reason)` 列表）。

## 测试

测试完全基于内置的 mock 目录（`tests/mock_directory.py`），不连接任何真实目录、
DNS 或套接字：

```bash
python3 -m unittest discover -t . -s secure_referrals/tests -v
```

覆盖范围：

- 凭据：默认匿名、显式信任、大小写、SASL、客户端证书/私钥传播；
- TLS：LDAPS、StartTLS 成功与失败、降级阻止；
- 循环与上限：重复目标、5 跳上限、端口/scheme 区分、跨嵌套 hop；
- 候选选择：拒绝候选不阻塞后续、全部拒绝抛错、连接失败回退；
- 分页：手工 referral 跟随、全拒绝抛错、设置恢复；
- 缓存：目标/身份/TLS/是否带凭据分区、rebind 失效、关闭清理。
