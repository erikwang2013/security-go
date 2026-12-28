# Security Go — API 接口文档

本文档汇总 `security-go` 的全部公开 API 接口：核心类型、`Detector` 接口、`Engine` 注册表、存储后端接口与 HTTP 校验器构造器。

## 核心类型

### Result

检测结果结构体，由每个检测器返回：

```go
type Result struct {
    Name     string                 // 检测器名称
    Detected bool                   // 是否检测到攻击
    Message  string                 // 结果说明
    Severity Severity               // 严重程度
    Details  map[string]interface{} // 附加细节
}
```

### Severity

严重程度分级：

```go
type Severity int

const (
    SeverityLow      Severity = iota // 低风险
    SeverityMedium                   // 中风险
    SeverityHigh                     // 高风险
    SeverityCritical                 // 严重
)
```

## Detector 接口

所有检测器必须实现此接口：

```go
type Detector interface {
    Name() string                // 检测器唯一名称
    Detect(input string) *Result // 对输入执行检测，返回结果
}
```

## Engine 注册表

`Engine` 是统一入口，按名称注册和管理检测器：

```go
type Engine struct { /* ... */ }

func NewEngine() *Engine                          // 创建空 Engine
func (e *Engine) Register(d Detector)             // 注册检测器
func (e *Engine) Detect(name, input string) *Result // 按名称检测单个输入
func (e *Engine) DetectAll(input string) []*Result  // 全量检测（仅返回 Detected=true）
func (e *Engine) DetectRequest(r *http.Request) []*Result // 检测完整 HTTP 请求
```

`DetectRequest` 自动收集请求的 URL、Query、Headers、Cookies 作为输入。 它同时对每个输入做 URL 解码后重新扫描，`%3Cscript%3E` 这类编码载荷无法绕过检测。

## 注册入口

```go
// all 包提供一键注册全部零配置检测器（27 个）
all.RegisterAll(engine)
```

## 辅助函数

```go
// FirstMatch 返回第一个命中 input 的模式串；全部未命中返回 ("", false)
func FirstMatch(input string, patterns []*regexp.Regexp) (string, bool)
```

供自定义检测器复用内置的预编译模式，避免重复编译正则。

## 存储后端接口

`httpval.IPBlacklist` 通过该接口使用可插拔存储：

```go
type Backend interface {
    Incr(key string, window time.Duration) (int, error)   // 窗口内计数 +1
    Get(key string) (int, error)                          // 读取计数
    Block(key string, duration time.Duration) error       // 封禁指定时长
    IsBlocked(key string) (bool, error)                   // 是否已封禁
    Close() error                                         // 关闭并释放资源
}
```

实现：

| 后端 | 说明 |
|------|------|
| `storage.NewMemory() *Memory` | 内存实现，`sync.RWMutex` + map，30s 清理过期条目；`Close` 停止后台清理 |
| `storage.NewFile(path) (*File, error)` | JSON 文件持久化，每 30s 自动保存（临时文件 + rename 原子落盘）+ Close 时 flush |
| `redis.New(addr, password string, db int) *Backend` | `storage/redis` 子模块，Lua 原子 Incr，首次计数时设置窗口 TTL，需 `go-redis/v9` |

计数窗口从首次 `Incr` 起算，过期后下一次 `Incr` 重新从 1 开始；`Get` 没有窗口参数，按记录中的窗口判断是否返回 0。三个后端的窗口语义一致；`Memory` 与 `File` 按每条记录自己的窗口过期，不再使用固定的 5 分钟上限。

## HTTP 校验器

```go
// HTTP 方法白名单校验
e.Register(&httpval.Method{})

// 请求体大小限制（默认 10MB）
e.Register(httpval.NewBodySize(5 * 1024 * 1024)) // 5MB

// Content-Type 白名单（空白名单 = 拒绝所有）
e.Register(httpval.NewContentType([]string{
    "application/json", "application/x-www-form-urlencoded",
}))

// CSRF Origin 校验（跨域请求检查 Origin 与 Host 匹配）
e.Register(&httpval.CSRFOrigin{
    Host: "example.com", AllowList: []string{"api.example.com"},
})

// IP 黑名单（窗口内 N 次攻击自动封禁，默认 5次/60s → 封禁15分钟）
bl := httpval.NewIPBlacklist(mem) // mem 为任意 storage.Backend 实现
e.Register(bl)
blocked, _ := bl.RecordAttack(clientIP)
```

### JSON 嵌套深度与 Cookie 属性

| 构造器 | 说明 |
|--------|------|
| `NewNestedDepth(maxDepth, maxKeys) *NestedDepth` | 流式扫描 JSON 体：嵌套深度（默认 32）或元素数超限即报 `nested_depth`；非 JSON 与截断 JSON 永不命中 |
| `NewCookieAttrs(requireSecure, requireHttpOnly, requireSameSite) *CookieAttrs` | 校验单个 `Set-Cookie`：缺失属性、值超长（`MaxValueLen`）、空值（`RequireNonEmpty`） |

## 会话安全

`session` 包检测**客户端被劫持**、**篡改数据**、**异地登录**。它需要完整的 `*http.Request`（token、客户端 IP、User-Agent）以及应用自备的存储与密钥，因此不注册进 `Engine`，直接作为中间件/函数调用。

### Store 接口

会话绑定无法用 `storage.Backend`（只有计数与封禁）表达，因此 `session` 自带一个小接口：

```go
type Store interface {
    Save(key string, value []byte, ttl time.Duration) error
    Load(key string) ([]byte, error)   // 不存在或已过期返回 (nil, nil)
    Delete(key string) error
}

session.NewMemoryStore() *MemoryStore // 内存实现，30s 清理过期条目，Close 停止清理
```

### Session

```go
type Session struct {
    IP          string    `json:"ip"`           // 建立会话时的客户端 IP
    UserAgent   string    `json:"ua,omitempty"`
    Fingerprint string    `json:"fp,omitempty"` // 设备指纹（X-Device-Fingerprint 头）
    Country     string    `json:"country,omitempty"`
    IssuedAt    time.Time `json:"issued_at"`
    LastSeen    time.Time `json:"last_seen"`    // 每次 Check 滑动续期
}
```

### Tracker

检测器名 `session_guard`（见 `Tracker.Name()`）。

```go
type Tracker struct {
    Store             Store
    TTL               time.Duration              // 会话生命周期，默认 30m，每次 Check 滑动续期
    SubnetBits        int                        // 同地判定前缀，默认 24（IPv6 自动 +24）
    CountryOf         func(ip string) string     // 可选 GeoIP 钩子；为 nil 时跳过国家判定
    KnownNets         int                        // Observe 每用户保留的登录网段数，默认 8
    KnownNetTTL       time.Duration              // 登录网段保留时长，默认 90 天
    TokenSource       func(*http.Request) string // 默认 DefaultTokenSource
    TrustProxyHeaders bool                       // 默认 false
    FailClosed        bool                       // 默认 false
    Failures          int                        // 窗口内锁定 token 的失败次数阈值，默认 5
    FailureWindow     time.Duration              // 失败计数保留时长，超出不计，默认 5m
    Lockout           time.Duration              // 首次达阈值的锁定时长，每次翻倍，默认 15m
    MaxLockout        time.Duration              // 每次锁定翻倍的上限，默认 24h
    BackoffWindow     time.Duration              // 升级计数的保留时长，默认 24h
    StuffingLimit     int                        // 同一 IP 允许失败的不同身份数上限，默认 10
}
```

| 方法 | 说明 |
|------|------|
| `NewTracker(store) *Tracker` | 创建并填入默认值 |
| `Issue(token, r) error` | 登录成功后绑定 token → IP 网段 / UA / 指纹；空 token 返回错误 |
| `Check(r) *Result` | 逐请求校验，命中返回 `Detected: true`；通过时滑动续期 |
| `Observe(user, r) *Result` | 登录时比对该用户历史登录网段，出现新网段告警；首次登录无基线不告警 |
| `Guard(http.Handler) http.Handler` | 中间件包装，`Check` 命中即返回 401 |
| `Revoke(token) error` | 登出，会话立即失效 |
| `DefaultTokenSource(r) string` | 取 `Authorization: Bearer <token>`，其次 `session` Cookie |
| `RecordFailure(identity, r) error` | 记录一次登录失败（identity 为账号等认证键，r 提供客户端 IP）；窗口内达 `Failures`（默认 5 次 / 5 分钟）即锁定，每次锁定翻倍，上限 `MaxLockout`（默认 24h） |
| `CheckLogin(identity, r) *Result` | 登录前置检查：身份被锁定报 `token_locked`，或该 IP 已失败过 `StuffingLimit`（默认 10）个不同身份报 `credential_stuffing`，均为 Critical |
| `GuardLogin(next, identity) http.Handler` | 登录端点中间件：命中即 429 并带 `Retry-After`；放行后 401 记一次失败，2xx 清零 |
| `IsLocked(token) (bool, time.Time)` | 是否处于锁定及解锁时间；存储故障按未锁定处理 |
| `ClearFailures(token) error` | 登录成功后清零失败计数（不清除锁定，锁定按自身计时） |

`Details["reason"]` 取值：

| reason | 触发条件 | 严重程度 |
|--------|---------|---------|
| `missing_token` | 请求未携带 token | High |
| `unknown_token` | token 未签发、已 `Revoke` 或已过期 | High |
| `token_locked` | 窗口内失败次数达阈值，token 被锁定 | Critical |
| `credential_stuffing` | 同一客户端 IP 在窗口内失败过的不同身份数达 `StuffingLimit` | Critical |
| `client_hijack` | UA 变化，或设备指纹变化 | Critical |
| `remote_login` | `CountryOf` 判定跨国家（Critical）/ IP 跨网段（High），`Check` 与 `Observe` 共用 | Critical / High |
| `store_error` | 存储读取失败且 `FailClosed = true` | High |

> `TrustProxyHeaders` 默认关闭：`X-Forwarded-For` / `X-Real-IP` 由客户端可控，开启后劫持者可伪造被绑定的 IP。开启后 `X-Forwarded-For` 取最右侧条目（受信代理追加的位置）；存储中损坏的会话绑定按未知 token 处理。仅在自有反向代理之后开启。
> `FailClosed` 默认关闭（存储故障时放行），与 `httpval.IPBlacklist` 一致。存储键为 token 的 SHA-256，存储泄露不会直接得到可用 token。

### Signer

检测器名 `data_tamper`（见 `Signer.Name()`）。

```go
type Signer struct {
    Secret  []byte           // 共享 HMAC 密钥，用 crypto/rand 生成
    MaxSkew time.Duration    // 时间戳允许偏差，默认 5m
    Nonces  storage.Backend  // 可选：非空时用窗口计数拦截签名重放（可跨实例，复用 Redis）
}

signer := session.NewSigner(secret, mem)
sig, err := signer.Sign(map[string]string{"amount": "100", "to": "bob"}) // "<unix-ts>.<nonce>.<mac>"
res := signer.Verify(params, sig)                                        // 参数被改动/密钥不符/超时/重放
```

参数以 `url.Values.Encode()` 规范化（排序 + 转义），map 顺序不影响结果。校验顺序为时间戳 → 签名 → nonce 计数，因此伪造签名无法消耗合法 nonce；`Nonces` 为 nil 时只能靠时间戳窗口限制重放。

`Details["reason"]` 取值：`signer_not_configured`（Critical）、`signature_mismatch`（Critical）、`replay`（Critical）、`store_error`（High，`Nonces` 存储失败时拒绝）、`signature_malformed`、`timestamp_invalid`、`signature_expired`、`timestamp_in_future`（High）。

## 文件上传辅助函数

上传检测除了作为检测器注册，还导出两个可直接调用的辅助函数：

```go
// HasMaliciousExt 判断文件名扩展名是否不在白名单内（15 种），无扩展名返回 true
func HasMaliciousExt(filename string) bool

// CheckExtension 与上面同源，但返回完整的 *Result（含严重程度与说明）
func (d *MaliciousFileUpload) CheckExtension(filename string) *security.Result
```

用于在文件落盘前做一次快速前置校验，无需构造 `Engine`。

## 项目宠物

`pet` 包用 `go:embed` 在编译期内嵌项目宠物哨兵鼠的 SVG，不引入任何第三方依赖，运行时也不读文件：

```go
func SVG() []byte         // 原始 SVG 字节；切片共享，调用方不应修改
func Handler() http.Handler // 以 image/svg+xml 提供，Cache-Control 一天
func Banner() string      // 终端友好的纯文本横幅，含结尾换行
```

```go
log.Println(pet.Banner())              // 启动时打印
http.Handle("/pet.svg", pet.Handler()) // 挂到调试路由
```

`Handler` 内部走 `http.ServeContent`，因此带 `Content-Length` 并支持 `Range` 与 `HEAD`；直接 `w.Write` 会超出 `net/http` 的 2 KiB 嗅探缓冲从而退化为 chunked 响应。

### 情绪：由检测结果驱动

宠物不是静态图片——它的盾徽、雷达与放大镜会随扫描结果变色，可直接当作威胁等级的状态指示：

```go
type Mood int

const (
    Calm     Mood = iota // 扫描无命中
    Watchful             // 有命中，但无 High / Critical
    Alarmed              // 至少一个 High 或 Critical，需要处置
)

func MoodOf(results []*security.Result) Mood  // 按最严重的命中定级
func SVGFor(m Mood) []byte                    // 该情绪的图形；未知取值回退 Calm
func MoodHandler(moodFor func(*http.Request) Mood) http.Handler
```

`MoodOf` 只统计 `Detected` 为真的结果——检测器即使在未命中时也带上 `Severity`，不能仅凭严重度字段拉响警报。命中越严重优先级越高，与结果顺序无关。

把引擎接上去，就是一张活的威胁状态图：

```go
e := security.NewEngine()
all.RegisterAll(e)

http.Handle("/pet.svg", pet.MoodHandler(func(r *http.Request) pet.Mood {
    return pet.MoodOf(e.DetectRequest(r))
}))
```

`MoodHandler` 带 `Cache-Control: no-store`——与静态的 `Handler` 不同，它的输出随扫描结果变化，缓存一天会返回过期的形态。

### 表情形态：内嵌到代码

12 种表情形态同样以 `go:embed` 内嵌，可按 slug 取图、解析名称，或挂载为静态图片路由：

```go
type Expression int

const (
    Smile Expression = iota
    Joy
    Cry
    Depressed
    Terrified
    Angry
    Coquettish
    Cute
    Pleasing
    Knocking
    Facepalm
    Tongue
)

func Expressions() []Expression                   // 按展示顺序返回全部 12 种形态
func (e Expression) String() string               // 稳定 slug，如 "smile"
func ExpressionOf(name string) (Expression, bool) // slug → 形态；未知名称返回 false
func SVGForExpression(e Expression) []byte        // 该形态的图形；未知取值回退 Smile
func ExpressionHandler() http.Handler
```

`ExpressionHandler` 按请求路径的最后一段取图，`.svg` 后缀可选：

```go
http.Handle("/pet/", pet.ExpressionHandler())
// GET /pet/smile.svg、/pet/joy、/pet/facepalm.svg ……
```

未知名称返回 404；响应为静态内容，缓存一天。`ExpressionOf` 只接受精确的小写 slug。

## 自定义检测器示例

```go
type MyDetector struct{}

func (d *MyDetector) Name() string { return "my_detector" }

func (d *MyDetector) Detect(input string) *security.Result {
    return &security.Result{
        Name: "my_detector", Detected: strings.Contains(input, "evil"),
        Severity: security.SeverityHigh, Message: "检测到恶意内容",
    }
}

e.Register(&MyDetector{})
```

---

Copyright (c) 2026 erik <erik@erik.xyz> — https://erik.xyz
