# NetMonitor

Windows桌面网络监控工具：查看实时流量、进程与目标服务、代理分流、实际AI出口、延迟及IP质量。支持已适配的 **Clash Verge Rev** 和 **FlClash**；NetMonitor不提供代理服务或订阅。

## 界面

<img src="docs/images/netmonitor-22.0.13.png" width="360" alt="NetMonitor 22.0.13 桌面面板：实时流量、代理状态、AI 节点、IP 质量与连接列表">

历史界面示例（v22.0.13），由用户提供，节点名称已遮挡，并非本次v22.0.22的实测截图。图中“入账中”为用户自行开启后的示例；首次启动默认为“已暂停”。节点、地区、分数和软件名称为当时示例，不是默认配置、代理推荐或可保证的检测结果。

## 最省事的安装方法

把下面一句话交给能操作你Windows电脑的AI：

> 请按本仓库对应正式Release的[AI安装指南](docs/AI_INSTALL.md)，下载安装NetMonitor，完成我现有Clash Verge Rev或FlClash的必要关联配置。默认使用非系统盘、关闭NetMonitor自启动、首次关闭历史流量入账；不要询问是否开启这两项。保留我的订阅、分流规则和个人数据，结束后告诉我实际完成了什么。

仓库：[313733807GG/netmonitor-pro](https://github.com/313733807GG/netmonitor-pro)。下载入口：[正式Release](https://github.com/313733807GG/netmonitor-pro/releases/latest)。以该Release的`release-manifest.json`和校验文件为准，不下载第三方改包。

程序包完整解压即可使用，不需要安装Python、Node或浏览器自动化组件。需要正常Windows管理员授权才能启用ETW精准采集。

## 默认体验

- 首次安装选可写的非系统固定盘，通常为`D:\Apps\NetMonitor`；没有合适磁盘时由AI说明并协助选择。
- NetMonitor自启动关闭，不创建定时任务。
- 首次历史流量入账关闭；实时监控和已有名称识别继续工作。
- 不后台启动Edge，不批量测速节点，不替换你的普通代理选择。
- 用户需要历史记录时再自行开启入账；升级保留已明确选择的入账状态。

## 文档

- [AI自动安装](docs/AI_INSTALL.md)：下载、校验、配置、验收及交付。
- [安装、升级与卸载](docs/INSTALLATION.md)。
- [两款代理软件的必要配置](docs/PROXY_SETUP.md)。
- [界面、连接名称与账本](docs/USAGE.md)。
- [后续维护和故障排查](docs/MAINTENANCE.md)。

IP评分依赖外部站点与当前线路；限流、验证和未就绪会明确提示。IPPure轻量接口未覆盖的地址不显示伪造分数，IPv6无系数不等于0%风险。未知进程/服务并不自动意味着恶意，工具也不保证识别所有目标。

### CleanIP需要自行配置API密钥

**因CleanIP网页改版，本版本的CleanIP质量查询改用授权MCP API，不再回退旧网页查询。** 请访问[CleanIP官网](https://cleanip.io/)，按当前页面指引领取或创建自己的API密钥。未配置时会显示配置提示，无法取得CleanIP结果；IPPure、流量监控和其他功能不受影响。

在**源码ZIP**根目录使用Python 3.12运行`py -3.12 -I tools/configure_cleanip.py`，通过隐藏输入配置密钥。凭据仅以当前Windows用户的DPAPI加密保存，不进入源码、程序ZIP或GitHub仓库；不要把密钥粘贴到命令行参数、Issue或聊天中。普通EXE运行不需要Python，只有配置或更换密钥的助手需要Python 3.12。配置后重启NetMonitor或手动刷新IP质量。

API只提供风险摘要，不保证包含网页全部24项核验状态；独立风险分仅在API实际返回且通过校验时保留为检测证据，未返回时不伪造。风险栏展示实际摘要命中与覆盖状态，未返回的细项不视为通过。具体步骤见[使用说明](docs/USAGE.md#6-ip质量能做什么不能做什么)。

实际兼容版本、许可证和签名状态见对应Release说明。未经该Release实测的客户端版本，不应仅因“使用Mihomo”就宣称完全兼容。
