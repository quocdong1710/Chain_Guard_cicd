# ChainGuard — Software Supply Chain Security Pipeline

> **Trạng thái:** [CI trên PR](.github/workflows/ci.yml) đã chạy build, test, scan, SBOM và policy gate trên GitHub. Phase 4 đã nghiệm thu 19/19 ca, gồm [release thật trên AWS](https://github.com/quocdong1710/Chain_Guard_cicd/actions/runs/49747141873/attempts/1). Phase 5 đã kiểm thử CD local; rollout ECS chưa nghiệm thu.

Mục tiêu: chỉ container image được build từ mã nguồn đã kiểm toán, quét sạch lỗ
hỏng, sinh SBOM, ký bằng Cosign và xác minh danh tính thành công mới được phép
triển khai lên AWS ECS Fargate.

---

## 1. Kiến trúc mục tiêu

```mermaid
flowchart LR
    Dev[Developer git push] --> GH[GitHub Actions CI]
    GH -->|OIDC Assume Role| IAM[AWS IAM Build Role]
    GH --> Build[Build Docker Multi-stage]
    Build --> SBOM[Syft: Sinh SBOM SPDX]
    Build --> Scan[Trivy: Quét CVE]
    Scan --> Policy{Policy Gate}
    SBOM --> Policy
    Policy -- Vi phạm (exit 1) --> Stop[Dừng Pipeline]
    Policy -- Hợp lệ (exit 0) --> Push[Push ECR theo SHA Digest]
    Push --> Sign[Cosign: Ký số Keyless & Attest SBOM]
    Sign --> Meta[Lưu Release Metadata lên S3]
    Meta --> CD[GitHub Actions CD]
    CD -->|OIDC Assume Role| IAMDeploy[AWS IAM Deploy Role]
    CD --> Verify{Cosign Verify Signature & Attestation}
    Verify -- Không hợp lệ / Chưa ký --> Block[Từ chối triển khai]
    Verify -- Hợp lệ --> ECS[Deploy lên AWS ECS Fargate]
```

### Nguyên tắc cốt lõi

- **Tham chiếu bằng digest:** không dùng tag mutable để deploy; mọi bước sau push
  dùng `repo@sha256:...`.
- **Không dùng static credentials:** kết nối GitHub Actions → AWS qua OIDC STS.
- **Least privilege:** tách `chainguard-app-github-oidc-build-role` (push ECR,
  ghi metadata) và `chainguard-app-github-oidc-deploy-role` (đọc image/metadata,
  cập nhật đúng ECS service).
- **Chỉ Docker:** không cài Node, Python, Terraform, AWS CLI lên máy host. Xem
  [docs/TOOLING.md](docs/TOOLING.md).

---

## 2. Cấu trúc repository hiện có

```text
chainguard/
├── .github/workflows/
│   ├── ci.yml                   # Kiểm tra PR; không cấp AWS credentials
│   ├── release.yml              # Phát hành thủ công từ main
│   └── check-deploy-access.yml   # Kiểm tra OIDC subject và assume deploy role
├── app/                          # Ứng dụng mẫu Node.js + TypeScript
│   ├── src/index.ts              # HTTP server: / và /health
│   ├── package.json
│   ├── package-lock.json
│   ├── tsconfig.json             # Kiểm tra kiểu, không phát sinh file
│   ├── tsconfig.build.json       # Biên dịch ra dist/
│   ├── Dockerfile                # 2 stage: build -> runtime chỉ có dist/
│   └── .dockerignore
├── bootstrap/                    # S3 state bucket + role truy cập backend
│   ├── main.tf
│   ├── variables.tf
│   ├── local.tf
│   └── terraform.tfvars.example
├── infra/                        # Hạ tầng chính
│   ├── ecr.tf                    # ECR immutable, KMS, quét khi push
│   ├── ecs.tf                    # ECS cluster, service, task definition
│   ├── iam_oidc.tf               # GitHub OIDC provider + build/deploy role
│   ├── s3_metadata.tf            # Bucket metadata + KMS
│   ├── cloudtrail.tf             # Trail + audit bucket
│   ├── vpc.tf                    # Subnet, route table, internet gateway
│   ├── providers.tf              # Provider + S3 backend
│   ├── variables.tf
│   ├── outputs.tf
│   ├── local.tf
│   ├── backend-dev.hcl
│   ├── terraform.tfvars
│   └── task-definition.json      # Template tham khảo, có placeholder
├── policy/                       # Ngưỡng phát hành, yêu cầu báo cáo và SPDX
├── scripts/
│   └── write_metadata.py         # Sinh JSON bằng chứng; AWS CLI upload riêng
├── trivy/Dockerfile              # Image Trivy đã ghim phiên bản
├── docs/TOOLING.md               # Quy tắc và lệnh chạy công cụ bằng Docker
├── docker-compose.yaml           # App local + toolchain + scanner
├── IMPLEMENTATION_PLAN.md
├── ChainGuard.md                 # Đặc tả kỹ thuật (mục tiêu)
├── REPO_STRUCTURE.md             # Mô tả thiết kế (mục tiêu, chưa khớp hoàn toàn)
└── README.md
```

Policy gate nằm ở `scripts/check_policy.py`. Workflow triển khai ECS chưa có.

---

## 3. Tech Stack

| Thành phần | Công nghệ | Trạng thái |
|---|---|---|
| **IaC** | Terraform >= 1.10 | Đã viết, chưa apply |
| **Container Engine** | Docker / Docker Compose | Có cấu hình, chưa chạy |
| **Runtime** | Node.js 26 (Alpine), TypeScript 6 | Build/typecheck đã chạy ngoài container |
| **Compute** | AWS ECS Fargate | Đã viết, chưa deploy |
| **Registry** | AWS ECR (immutable, KMS) | Đã viết, chưa apply |
| **Authentication** | GitHub OIDC + AWS IAM | Đã viết, chưa kiểm chứng |
| **Audit Trail** | CloudTrail + S3 | Đã viết, chưa bật |
| **SBOM / Scan / Sign** | Syft, Trivy, Cosign | CI đã kiểm chứng; ký keyless trên ECR chờ release thật |

---

## 4. Công cụ: chỉ chạy trong Docker

Không cài bất cứ thứ gì lên máy host. Mọi lệnh dùng container đã ghim phiên bản:

| Công cụ | Image |
|---|---|
| Node / npm | `node:26-alpine` |
| Python | `python:3.13-slim` |
| Terraform | `hashicorp/terraform:1.10.5` |
| AWS CLI | `amazon/aws-cli:2.39.3` |
| Trivy | `aquasec/trivy:0.76.1` |

Chi tiết lệnh và cách mount credential: [docs/TOOLING.md](docs/TOOLING.md).

Để chạy lại trên máy Windows, bật Docker Desktop với Linux Engine.

---

## 5. Khởi tạo hạ tầng

Chạy tất cả lệnh từ thư mục gốc project. `docker compose` tự mount `./` vào
`/workspace`; riêng `bootstrap` cần `--workdir`.

### Bước 1 — Bootstrap backend state

`bootstrap/` tạo S3 bucket chứa state và role chỉ có quyền đọc/ghi state. Nó
**không** cấp quyền tạo tài nguyên AWS.

```powershell
Copy-Item bootstrap\terraform.tfvars.example bootstrap\terraform.tfvars
# Sửa ARN trong bootstrap\terraform.tfvars trước khi chạy

docker compose --profile tools run --rm --workdir /workspace/bootstrap `
  -v "${env:USERPROFILE}\.aws:/root/.aws:ro" `
  -e AWS_PROFILE `
  -e AWS_REGION=ap-southeast-1 `
  terraform init

docker compose --profile tools run --rm --workdir /workspace/bootstrap `
  -v "${env:USERPROFILE}\.aws:/root/.aws:ro" `
  -e AWS_PROFILE `
  -e AWS_REGION=ap-southeast-1 `
  terraform apply
```

Ghi lại hai output:

```powershell
docker compose --profile tools run --rm --workdir /workspace/bootstrap `
  -v "${env:USERPROFILE}\.aws:/root/.aws:ro" -e AWS_PROFILE `
  terraform output -raw terraform_state_bucket

docker compose --profile tools run --rm --workdir /workspace/bootstrap `
  -v "${env:USERPROFILE}\.aws:/root/.aws:ro" -e AWS_PROFILE `
  terraform output -raw terraform_backend_role_arn
```

### Bước 2 — Khởi tạo backend cho `infra/`

Copy `infra/backend-identity.hcl.example` thành `infra/backend-identity.hcl`;
điền bucket và backend role ARN từ hai output trên. File này được gitignore.
Profile truyền vào container là danh tính provisioning; danh tính này phải
được phép `sts:AssumeRole` backend role. Chỉ backend assume role, AWS provider
vẫn dùng profile provisioning.

```powershell
docker compose --profile tools run --rm `
  -v "${env:USERPROFILE}\.aws:/root/.aws:ro" `
  -e AWS_PROFILE `
  -e AWS_REGION=ap-southeast-1 `
  terraform init -backend-config=backend-dev.hcl `
  -backend-config=backend-identity.hcl
```

`backend-dev.hcl` giữ `key`, `region`, `encrypt`; `use_lockfile` đã bật trong
`providers.tf`, không lặp lại. Giá trị bucket phải truyền khi init vì backend
block không đọc được biến Terraform.

### Bước 3 — Tạo ECR trước khi có image

Giữ `enable_runtime = false` và chưa đặt `app_image_digest`. Terraform tạo
ECR, IAM, bucket, mạng và cluster; chưa tạo task definition hoặc ECS service.
Không cần `-target` hoặc digest giả.

```powershell
docker compose --profile tools run --rm `
  -v "${env:USERPROFILE}\.aws:/root/.aws:ro" -e AWS_PROFILE `
  -e AWS_REGION=ap-southeast-1 `
  terraform plan

docker compose --profile tools run --rm `
  -v "${env:USERPROFILE}\.aws:/root/.aws:ro" -e AWS_PROFILE `
  -e AWS_REGION=ap-southeast-1 `
  terraform apply
```

Sau đó build, scan, policy gate, push, ký và verify release đầu tiên.
Pipeline này chưa được triển khai; dừng ở hạ tầng nền cho đến khi có bằng chứng
verify đúng digest, issuer và signer identity cùng SBOM attestation.

### Bước 4 — Bật runtime sau khi verify release đầu tiên

Lưu `enable_runtime = true` và `app_image_digest` của release bootstrap vào
`infra/terraform.tfvars`, rồi plan/apply. Giữ hai giá trị đó sau bootstrap.

```powershell
docker compose --profile tools run --rm `
  -v "${env:USERPROFILE}\.aws:/root/.aws:ro" -e AWS_PROFILE `
  -e AWS_REGION=ap-southeast-1 `
  terraform plan

docker compose --profile tools run --rm `
  -v "${env:USERPROFILE}\.aws:/root/.aws:ro" -e AWS_PROFILE `
  -e AWS_REGION=ap-southeast-1 `
  terraform apply
```

Terraform tạo revision ban đầu. Sau đó CD verify và cập nhật revision active;
Terraform bỏ qua drift `task_definition` trên service để không rollback CD.
Thay đổi hardening trong Terraform phải được xuất thành template mới và phát
hành qua CD mới áp dụng lên task đang chạy. Xem [infra/README.md](infra/README.md).

`prevent_destroy` trên service chặn việc vô tình đặt lại runtime về false.
Terraform không tự verify chữ ký; quyền provisioning vẫn là đường quản trị
đặc quyền, cần được tách khỏi quyền build/deploy thường ngày.

Sau khi apply, lấy output để cấu hình GitHub Repository Variables:

- `AWS_BUILD_ROLE_ARN`, `AWS_DEPLOY_ROLE_ARN`
- `METADATA_S3_BUCKET`, `ECR_REGISTRY_URL`, `AWS_REGION`

### Bước 5 — Chạy và kiểm tra cục bộ

```bash
docker compose build app
docker compose up app
docker compose exec app node -e "fetch('http://127.0.0.1:3000/health').then(async r=>{console.log(await r.text());process.exit(r.ok?0:1)}).catch(()=>process.exit(1))"
```

Service `app` chạy read-only, user `1000:1000`, drop toàn bộ capability — mô
phỏng cấu hình ECS.

Quét filesystem `app/`:

```bash
docker compose --profile scan run --rm trivy
```

Trivy tải cơ sở dữ liệu CVE lần đầu và lưu trong volume `trivy-cache`; lệnh trả
mã lỗi 1 nếu có lỗ hổng HIGH/CRITICAL. Đây chưa phải bước quét image phát hành.

---

## 6. Trạng thái kiểm chứng

| Hạng mục | Trạng thái |
|---|---|
| `npm ci` / `typecheck` / `build` (Node 24 trên Windows) | Đã chạy, exit 0 |
| `GET /health` khi chạy `node dist/index.js` | 200, body `ok` |
| `docker build` image ứng dụng | Đã chạy local và trong CI trên GitHub |
| Container read-only / non-root | Đã chạy smoke test với `--read-only`, UID/GID 1000 và bỏ toàn bộ capability |
| `terraform fmt` / `init` / `validate` | Cấu hình mới **chưa chạy**; kết quả lịch sử không xác nhận bản này |
| `terraform plan` / `apply` | Bản mới **chưa plan/apply**; plan thử lịch sử không phải deploy |
| ECS runtime, IAM allow/deny, CloudTrail log delivery | **Chưa kiểm chứng** |
| CI, SBOM và policy gate | Đã chạy trên GitHub; hai tình huống lỗi bị chặn đúng bước |
| Ký/verify trên ECR và metadata versioned trên S3 | Có workflow; chưa nghiệm thu end-to-end |

Không có kết quả nào ở trên được coi là bằng chứng hệ thống đã chạy đúng trên
AWS cho một release cụ thể.

### Phát hành từ `main` (giai đoạn 4)

1. Hoàn thành P3-29: bảo vệ `main`, yêu cầu PR và status check **Build, scan and policy**. Khi chưa bật, workflow release dừng trước khi build hoặc lấy AWS credentials.
2. Cần hạ tầng foundation, chưa cần ECS service. Đặt GitHub **repository variables**: `AWS_REGION`, `AWS_BUILD_ROLE_ARN` (output `build_role_arn`), `ECR_REGISTRY_URL` (output `ecr_repository_url`, gồm cả tên repository, **không** có `https://`), `METADATA_S3_BUCKET` (output `metadata_s3_bucket`). ECR dùng immutable tags; bucket metadata bật versioning. Build job không dùng GitHub Environment, để OIDC subject vẫn là nhánh `main`.
3. Sau khi merge workflow, chọn **Actions → ChainGuard release → Run workflow → main**. `scripts/ci/run.sh` kiểm tra lại đúng SHA và giữ `image.tar`. Chỉ khi policy đạt, `scripts/release/publish.sh` mới load archive, push tag `release-<sha>-<run_id>-<attempt>` và đối chiếu digest của manifest ECR cùng config digest trong archive. Không tái sử dụng artifact từ PR.
4. Cosign **3.1.6** ký keyless và attest `spdxjson` theo digest, dùng bundle/referrers OCI. Verifier yêu cầu issuer `https://token.actions.githubusercontent.com` và identity `https://github.com/<owner>/<repo>/.github/workflows/release.yml@refs/heads/main`. Chữ ký có annotation `release` riêng cho lượt chạy. Một digest có thể có nhiều attestation hợp lệ: kiểm cả subject và nội dung SPDX đúng của lượt chạy. Phiên bản Cosign/Python được pin bằng digest trong `scripts/release/Dockerfile`; AWS CLI 2.39.3 trong `publish.sh`; các Actions pin theo commit SHA trong workflow.
5. AWS CLI ghi `sbom/<tag>.spdx.json` trước, `releases/<tag>.json` sau, dùng SHA-256 và điều kiện không ghi đè. `scripts/write_metadata.py` xác nhận checksum và version ID từ S3. Xem **job summary** hoặc artifact `release-<run_id>-<attempt>/cd-input.json` để lấy **bucket, key, version ID, SHA-256 của metadata và image URI theo digest**. Metadata trỏ tới đúng version của SBOM; version của chính metadata chỉ có sau thao tác put, nên nằm ở `cd-input.json`. CD cần đọc theo version, đối chiếu SHA-256, rồi tự verify chữ ký/attestation với identity/issuer nêu trên.

Nếu lỗi sau push, tag ECR có thể đã tồn tại; nếu lỗi sau put SBOM, S3 có thể đã có SBOM. Không dùng riêng việc tồn tại tag/object làm bằng chứng release đạt. Chỉ bàn giao lượt chạy thành công có `cd-input.json`. Chọn **Re-run all jobs** để tạo tag/key mới và chạy lại gate, không xóa tag cũ hoặc đổi ECR thành mutable. Nghiệm thu yêu cầu **hai lượt trên ECR immutable thật**, kiểm tra metadata/SBOM theo version và CloudTrail data events. Test registry local không thay thế bước này.

---

### Triển khai lên ECS (giai đoạn 5)

Workflow `.github/workflows/deploy.yml` nhận `cd-input.json` từ release thành công,
dùng Environment `dev` và deploy role riêng để xác minh lại chữ ký/SBOM trước khi
cập nhật ECS bằng digest. Có chế độ `verify_only` cho release đầu tiên trước bootstrap.

Chạy [ChainGuard Deploy](.github/workflows/deploy.yml) từ `main`, dán receipt vào
`cd_input` và giữ `verify_only=true` để kiểm tra release mà không cập nhật ECS.
Chỉ chọn `verify_only=false` sau khi service đã được bootstrap và cấu hình đủ
cluster, service, ARN revision template và execution role.

## 7. Kịch bản demo tấn công (chưa triển khai)

Kế hoạch demo nằm trong `IMPLEMENTATION_PLAN.md` giai đoạn 6. Hiện chưa có
`scripts/tamper_demo.sh` để tự động chạy đầy đủ các kịch bản dưới đây:

| Kịch bản | Kết quả mong đợi |
|---|---|
| Luồng hợp lệ | Build → Scan → Ký → Verify → Deploy |
| Image chưa ký | `cosign verify` thất bại → chặn deploy |
| Ký sai danh tính | Không khớp OIDC identity → chặn deploy |
| CVE vượt ngưỡng | Policy gate exit 1 → chặn ký và push |
| Thiếu SBOM | Policy gate fail closed |

---

## 8. Threat Model

### Hệ thống phòng thủ được gì

- **Registry tampering:** ECR immutable tag; deploy không có chữ ký hợp lệ từ CI
  sẽ bị chặn ở pipeline CD.
- **Compromised dependencies:** policy gate ngăn CVE vượt ngưỡng lọt vào runtime.
- **Stale/phantom images:** release record trên S3 đối soát ngược về commit,
  workflow run và kết quả scan.
- **Credential leakage:** không có AWS access key trong GitHub Secrets.

### Giới hạn

- ECS Fargate không có native admission controller như EKS + Kyverno; chốt chặn
  nằm ở pipeline CD, không nằm ở runtime.
- Người có quyền AWS trực tiếp hoặc quyền sửa workflow tin cậy có thể vượt cơ
  chế CD.
- Mạng lab dùng public subnet + public IP để ra Internet; không phải mạng private
  hoàn toàn và không mở inbound.
