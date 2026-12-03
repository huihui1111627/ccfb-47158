# 省气象局容器镜像仓库(模拟)

用 Go 实现的容器镜像仓库服务:层、清单、标签、推送、拉取、访问授权,
客户端与仓库在同一进程里通过 HTTP 模拟,自带网页界面和随机对照自测。

## 运行

```sh
go run .                 # 启动服务(默认 :8080),自动填充演示数据
go run . -addr :18080    # 指定端口
go run . -selftest       # 随机对照自测(4 个种子 x 800 操作)
go test ./...            # go test 入口的自测
```

网页:`/` 项目与仓库,`/repo?name=...` 仓库详情(标签、镜像、签名/软件清单附件、提升来源),
`/manifest?repo=...&digest=...` 清单详情,`/events` 每次拉取的签名检查结果与放行/拒绝原因,
`/promotions` 提升记录。

## 功能与规则

1. **提升** `POST /api/promote` `{source,target,digest,tags,referrers:{mode: none|all|types|selected,...}}`:
   不重新上传任何层,签名和软件清单附件按选择一起带过去;提升前后按摘要拉到的字节一字不差;
   需要对源仓库的 `pull` 和目标仓库的 `push` 权限。
2. **跨仓库挂层** `POST /api/repos/{repo}/blobs/uploads?mount={digest}&from={repo}`:
   另一仓库已有这一层且调用方对来源仓库有读权限时直接引用(201),省掉上传;
   否则返回与"层不存在"完全相同的 202,客户端正常走两段式上传,回应不泄露来源仓库里有没有这一层。
3. **签名/软件清单 = 带 subject 的独立清单**:仓库按被说明镜像的摘要建索引,
   `GET /api/repos/{repo}/referrers/{digest}?artifactType=...` 列出说明,可按类型过滤;
   说明本身也能再被说明(链式)。
4. **注解查询** `GET /api/annotations/query?key=...&value=...&repo=...&offset=&limit=`:
   按键和值查镜像(如 `builder.schema=v2`),按推送时间排序(新的在前),分页返回。
5. **两种散列算法**(sha256 / sha512):内容入库时两种摘要都登记,用任意一种都能找到同一份内容;
   推送时声明的摘要与实际内容对不上的一律拒收(`DIGEST_MISMATCH`);
   清单引用的摘要在本仓库找不到对应内容的一律拒收(`MISSING_BLOB` / `UNKNOWN_SUBJECT`)。
6. **新旧两种清单格式**:拉取请求带 `Accept` 列表,仓库从该镜像(同一配置)的各写法里挑一种客户端能读的返回;
   都读不了返回 `406 UNSUPPORTED_FORMAT`;按摘要拉取返回的字节与推送时一模一样,不做任何改写。
7. **准入规则**:仓库可配置 `requiredDepartments`,拉取镜像时必须有名单内处室的签名挂在这个镜像上;
   没有签名(`NO_SIGNATURE`)、签名处室不在名单(`SIGNER_NOT_ALLOWED`)、签名挂在别的摘要上(`WRONG_SUBJECT`)
   都拒绝,并在响应和拉取记录里说明缺的是什么。

## 权限模型

令牌按仓库授权动作:`pull` / `push` / `admin`(仓库名 `*` 为通配)。
请求头 `Authorization: Bearer <token>`。无令牌 401,无权限 403。

## API 一览

- `POST /api/repos` `{name, admission?}`(admin)建仓库;`GET /api/repos` 列表
- `POST /api/repos/{r}/blobs/uploads`(`?mount=&from=`)开上传 / 跨仓库挂层
- `PUT /api/repos/{r}/blobs/uploads/{id}?digest=` 传层(校验摘要)
- `GET /api/repos/{r}/blobs/{digest}` 拉层
- `PUT /api/repos/{r}/manifests/{tag|digest}` 推清单(按标签推时用 `X-Digest-Algo` 选算法)
- `GET /api/repos/{r}/manifests/{tag|digest}` 拉清单(`Accept` 协商格式)
- `GET /api/repos/{r}/referrers/{digest}?artifactType=` 说明索引
- `GET /api/annotations/query` 注解查询;`POST /api/promote` 提升
- `GET /api/events` 拉取记录;`GET /api/promotions` 提升记录

## 自测

`selftest.go` 用固定种子随机生成项目、镜像、标签、附件、签名和权限各异的令牌,
随机发起推送、拉取、提升、挂层、注解查询、附件查询等请求(格式与散列算法也随机);
`model.go` 是一个不看服务端内部状态、按规则逐条独立判断的参照实现,
每个请求的状态码、错误码、返回字节、事件流、提升记录都与参照对照,全部对上才算通过。
