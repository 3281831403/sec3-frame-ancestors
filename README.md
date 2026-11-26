页面允许被任意站点嵌入，攻击者把转账按钮盖在抽奖转盘下面，用户点下去钱就转走了：页面只能在明确列出的来源里被嵌入，允许的来源必须逐个写出，任何通配来源一律禁止；新式嵌入指令与旧式嵌入头必须同时下发，并且表达同一组允许来源；来源的协议必须显式写出，主机与协议都要逐个精确比对；批量校验多个页面时，每个页面各自判定，互不沿用。不变量有两条：没有任何页面允许被任意来源嵌入；同一个页面连续判定两次必须得到相同结果。

嵌入策略由两个头部共同表达：内容安全策略中的 frame-ancestors 指令，以及旧式嵌入头 X-Frame-Options。允许的来源只能是关键字 none 或 self，或者写明协议的来源地址。旧式嵌入头只接受 DENY、SAMEORIGIN、ALLOW-FROM 加一个来源，以及历史上的 ALLOWALL。

单个页面的判定结果是一个字典，包含页面名、允许的来源列表、是否对任意来源开放、两个头部是否一致、是否通过，以及全部问题代码。问题代码固定为以下取值：missing-csp、missing-frame-ancestors、open-policy、wildcard、missing-scheme、invalid-source、untrusted-host、missing-legacy、invalid-legacy、inconsistent-headers、empty-sources。

问题代码的顺序始终按字母升序给出，同一个输入连续调用必须返回相同的判定结果。

## 字段表

| 字段 | 取值 |
| --- | --- |
| 所属领域 | 安全 |
| 子方向 | 漏洞检测与攻防 |
| 任务类型 | Bugfix |
| 语言/框架 | Python 3, pytest |
| 环境可复现等级 | 无外部依赖 |

