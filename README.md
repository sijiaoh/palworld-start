# palworld-start

朋友间玩的帕鲁专用服务器的开服页面。

- `index.html`：GitHub Pages 上的页面。输入进服密码后开服，显示服务器地址
- `fc/index.py`：阿里云函数计算（FC 3.0，HTTP 触发器）。校验密码后用执行角色的 STS 凭证调用 ECS `StartInstance` / `DescribeInstances`

服务器没人在线一段时间后会在服务器端自动关机（节省停机模式），不在本仓库内。
