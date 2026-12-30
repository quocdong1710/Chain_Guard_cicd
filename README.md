# ChainGuard — CI/CD bảo mật cho ứng dụng container trên AWS

ChainGuard dùng GitHub Actions để kiểm tra ứng dụng Node.js/TypeScript, ký Docker image và triển khai lên **Amazon ECS Fargate**. Trước khi cập nhật ECS, pipeline xác minh nguồn gốc image và đối chiếu danh sách thành phần phần mềm (SBOM) với chứng thực đã ký.

| Bạn muốn làm gì? | Bắt đầu từ đâu? |
|---|---|
| Chạy ứng dụng mẫu, kiểm tra mã và quét lỗ hổng | [Chạy trên máy cá nhân](#chạy-trên-máy-cá-nhân) — chỉ cần Git và Docker |
| Đưa dịch vụ Node.js của bạn vào repo | [Thay ứng dụng mẫu](#thay-ứng-dụng-mẫu) |
| Phát hành và triển khai lần đầu | [Dựng môi trường AWS](#dựng-môi-trường-aws) |
| Cập nhật ứng dụng, rollback hoặc dọn tài nguyên | [Vận hành](#vận-hành) |

## Thành phần và công nghệ

| Thành phần | Công nghệ | Vai trò |
|---|---|---|
| [Ứng dụng](app/) | Node.js, TypeScript, npm, Docker, Alpine Linux | HTTP server mẫu, image nhiều giai đoạn, chạy bằng user không phải root |
| [CI](scripts/ci/) và [chính sách](policy/policy.yaml) | GitHub Actions, Trivy, Syft, Python | Quét mã nguồn và image, tạo SBOM định dạng SPDX, kiểm tra báo cáo |
| [Phát hành](scripts/release/) | Cosign keyless, Amazon ECR, S3 Versioning | Ký image theo digest, chứng thực SBOM, lưu metadata theo phiên bản |
| [Triển khai](scripts/deploy/) | AWS CLI, ECS Fargate, CloudWatch Logs | Xác minh release, cập nhật service, đối chiếu digest, sức khỏe và log của task |
| [Backend Terraform](bootstrap/) và [hạ tầng](infra/) | Terraform, S3, IAM, GitHub OIDC, KMS, CloudTrail | Lưu state, cấp quyền AWS tạm thời, mã hóa và ghi nhật ký truy cập |

## Luồng CI/CD

```mermaid
flowchart TD
    PR[Pull request] --> CI[Build, test và quét]
    CI -->|Đạt và được merge| M[main]
    M -->|Chạy Release| R[Build một lần và kiểm tra chính sách]
    R -->|Đạt| E[ECR: image, chữ ký và chứng thực]
    E --> S[S3: metadata và SBOM]
    S --> I[cd-input.json]
    I -->|Chạy Deploy và duyệt dev| V[Xác minh release]
    V -->|verify_only = true| A[verification.json]
    V -->|verify_only = false| F[ECS Fargate]
    F --> H[Kiểm tra digest, health và log]
```

| Workflow trong GitHub Actions | Cách chạy | Khi nào dùng |
|---|---|---|
| [ChainGuard CI](.github/workflows/ci.yml) | Tự động trên PR hoặc thủ công với `scenario=normal` | Kiểm tra trước khi merge, không cần quyền AWS |
| [ChainGuard Release](.github/workflows/release.yml) | Thủ công từ `main` | Phát hành image và lấy `cd-input.json` để chuyển sang Deploy |
| [Check deploy access](.github/workflows/check-deploy-access.yml) | Thủ công, qua Environment `dev` | Kiểm tra danh tính AWS; bật `check_runtime` để đọc thêm service, task và log |
| [ChainGuard Deploy](.github/workflows/deploy.yml) | Thủ công từ `main`, qua `dev` | Xác minh bằng `verify_only=true` hoặc triển khai bằng `false` |

CI kiểm tra commit của PR. Release build lại từ commit trên `main`, quét và tạo SBOM từ **cùng một image**. [Chính sách](policy/policy.yaml) chặn phát hành nếu thiếu báo cáo hoặc có lỗ hổng `HIGH` hay `CRITICAL`, kể cả khi chưa có bản vá.

Build role đẩy image lên ECR và ghi bằng chứng vào S3. Deploy role đọc đúng phiên bản bằng chứng, kiểm tra chữ ký Cosign, danh tính workflow, SBOM và digest ECR trước khi thay đổi ECS. Deploy không build lại image.

## Chạy trên máy cá nhân

Dùng PowerShell và Docker Compose v2 ở chế độ Linux containers. Nếu đã clone repo, chạy từ thư mục gốc và bỏ qua hai lệnh đầu.

```powershell
git clone https://github.com/quocdong1710/Chain_Guard_cicd.git
cd Chain_Guard_cicd
docker compose up -d --build --wait app
Invoke-RestMethod http://127.0.0.1:3000/
Invoke-RestMethod http://127.0.0.1:3000/health
```

Kết quả mong đợi: `/` trả `Hello, World!`, `/health` trả `ok` với HTTP 200. Xem log bằng `docker compose logs app`. Dừng bằng `docker compose down`.

**Nếu cổng 3000 bị chiếm hoặc Windows chặn**, dùng cổng khác trên máy, giữ nguyên cổng trong container:

```powershell
docker compose down
docker compose build app
docker compose run -d --rm --name chainguard-demo -p 127.0.0.1:18080:3000 app
Invoke-RestMethod http://127.0.0.1:18080/health
docker stop chainguard-demo
docker compose down
```

Để kiểm tra mã trước khi mở pull request:

```powershell
docker compose --profile tools run --rm npm ci
docker compose --profile tools run --rm npm run typecheck
docker compose --profile scan run --rm --build trivy
```

Lệnh Trivy trên chỉ quét thư mục `app/`. Để xem báo cáo quét image, SBOM và kết quả chính sách, mở **Actions → ChainGuard CI → chọn lượt chạy → Artifacts**.

## Thay ứng dụng mẫu

Các workflow chạy trong cùng repository với ứng dụng. Để dùng cho dịch vụ của bạn, tạo bản sao repo trên GitHub và thay nội dung [app/](app/). Giữ các workflow và thư mục `scripts/`, `policy/` ở thư mục gốc.

1. **Mã nguồn:** đặt `package.json`, `package-lock.json`, mã nguồn và `Dockerfile` trong `app/`. CI dùng thư mục này làm Docker build context. Thêm các bài kiểm thử nghiệp vụ vào quy trình build hoặc CI của bạn.
2. **Image:** dùng [Dockerfile mẫu](app/Dockerfile) làm điểm xuất phát. Bước [kiểm tra thành phần](scripts/ci/evidence.py) yêu cầu Linux AMD64, Alpine, Node.js và các dependency khớp npm lockfile. Runtime không chứa npm. Nếu ứng dụng có dependency khi chạy, hãy đưa cả `node_modules` dành cho production vào image.
3. **Khởi động và kiểm tra:** [smoke test](scripts/ci/smoke.mjs) chạy `node dist/index.js`, kiểm tra `/` trả `Hello, World!` và `/health` trả `ok` trên cổng `3000`. Sửa các kỳ vọng này cho đúng API của bạn. Khi đổi cổng hoặc health check, cập nhật đồng thời [Compose](docker-compose.yaml) và [ECS](infra/ecs.tf).
4. **Quyền và log:** chạy được với UID/GID `1000:1000`, filesystem chỉ đọc và không có Linux capabilities bổ sung. Ghi log ra stdout/stderr để CD kiểm tra được log của task mới.

Mở PR và kiểm tra báo cáo CI trước khi phát hành. Khi đổi repository, cập nhật cả thông tin GitHub trong Terraform và cấu hình bảo vệ nhánh bên dưới.

## Dựng môi trường AWS

Phần này tạo tài nguyên tính phí. Cần Terraform ≥ 1.10, AWS CLI v2 đã đăng nhập, quyền tạo hạ tầng, một VPC có sẵn tại Singapore (`ap-southeast-1`) và quyền quản trị repository GitHub của bạn. Kiểm tra đúng tài khoản và xem plan trước khi xác nhận `apply`.

Terraform tạo GitHub OIDC provider và các tài nguyên có tên cố định như `chainguard-repo` và `chainguard-ecs-cluster`. Nếu tài khoản đã có provider hoặc tên trùng, xác định tài nguyên nào sẽ dùng chung và chỉnh cấu hình trước khi apply.

### 1. Tạo nơi lưu Terraform state

```powershell
$env:AWS_REGION = 'ap-southeast-1'
aws sts get-caller-identity
if (!(Test-Path bootstrap/terraform.tfvars.manual)) {
    Copy-Item bootstrap/terraform.tfvars.example bootstrap/terraform.tfvars.manual
}
```

Trong `bootstrap/terraform.tfvars.manual`, điền ARN IAM user hoặc role được phép truy cập backend vào `terraform_assumer_arns` và ARN của quản trị viên state vào `state_admin_arns`. Bao gồm danh tính quản trị đang chạy bootstrap. Không dùng ARN phiên STS hoặc ghi access key vào file.

```powershell
terraform -chdir=bootstrap init
terraform -chdir=bootstrap apply '-var-file=terraform.tfvars.manual'
terraform -chdir=bootstrap output
if (!(Test-Path infra/backend-identity.hcl)) {
    Copy-Item infra/backend-identity.hcl.example infra/backend-identity.hcl
}
```

Trong `infra/backend-identity.hcl`, đặt `bucket` bằng output `terraform_state_bucket` và `assume_role.role_arn` bằng `terraform_backend_role_arn`. Role này chỉ quản lý state. Giữ phiên AWS có quyền tạo hạ tầng để Terraform provider sử dụng.

### 2. Tạo hạ tầng nền trước khi có image

Chỉnh [infra/terraform.tfvars](infra/terraform.tfvars) cho môi trường của bạn:

- `github_org`, `github_repo`, `github_owner_id`, `github_repo_id`: tên và ID số của chủ sở hữu và repository. Với GitHub CLI, lấy thông tin bằng `gh api repos/OWNER/REPO --jq '[.owner.login, .name, .owner.id, .id]'` sau khi thay `OWNER/REPO`.
- `vpc_id`, `public_subnet_cidr`, `private_subnet_cidr`, `availability_zone`: dùng VPC của bạn và hai dải subnet chưa sử dụng trong VPC.
- `create_internet_gateway`: đặt `false` nếu VPC đã gắn Internet Gateway, `true` nếu cần tạo mới.

**Lần dựng mới:** đặt `enable_runtime = false` và bỏ dòng `app_image_digest` cũ. Chưa có image đã xác minh để chạy ECS. File backend thứ hai dưới đây phải đứng sau `backend-dev.hcl` để ghi đè tên bucket mẫu.

```powershell
terraform -chdir=infra init -reconfigure '-backend-config=backend-dev.hcl' '-backend-config=backend-identity.hcl'
terraform -chdir=infra validate
terraform -chdir=infra plan
terraform -chdir=infra apply
terraform -chdir=infra output
```

### 3. Cấu hình GitHub

- Bật GitHub Actions và chạy CI trên một PR để check xuất hiện trong danh sách. Trong **Settings → Rules → Rulesets**, tạo rule đang hoạt động cho `main`: yêu cầu pull request và bắt buộc check `Build, scan and policy` từ GitHub Actions.
- Trong **Settings → Environments**, tạo `dev`, chỉ cho phép nhánh `main` và đặt người duyệt bắt buộc.
- Kiểm tra `sub` của token OIDC khớp [IAM trust policy](infra/iam_oidc.tf). Repo dùng dạng `repo:OWNER@OWNER_ID/REPO@REPO_ID` với hậu tố `:ref:refs/heads/main` cho build hoặc `:environment:dev` cho deploy.

Đặt biến cấp repository trong **Settings → Secrets and variables → Actions → Variables** và biến `dev` trong **Settings → Environments → dev**. Lấy giá trị từ `terraform -chdir=infra output`.

| Phạm vi | Biến GitHub | Giá trị |
|---|---|---|
| Repository | `AWS_REGION` | `ap-southeast-1` |
| Repository | `AWS_BUILD_ROLE_ARN` | `build_role_arn` |
| Repository | `ECR_REGISTRY_URL` | `ecr_repository_url` (gồm tên repository) |
| Repository | `METADATA_S3_BUCKET` | `metadata_s3_bucket` |
| Environment `dev` | `AWS_DEPLOY_ROLE_ARN` | `deploy_role_arn` |
| `dev`, sau khi bật runtime | `ECS_CLUSTER_NAME` | `ecs_cluster_name` |
| `dev`, sau khi bật runtime | `ECS_SERVICE_NAME` | `ecs_service_name` |
| `dev`, sau khi bật runtime | `ECS_TASK_DEFINITION_ARN` | `task_definition_arn` |
| `dev`, sau khi bật runtime | `ECS_EXECUTION_ROLE_ARN` | `ecs_execution_role_arn` |

### 4. Phát hành và xác minh lần đầu

1. Mở **Actions → ChainGuard Release → Run workflow**, chọn `main`. Khi thành công, tải và giải nén artifact `release-<run_id>-<attempt>`. File `cd-input.json` chứa digest image cùng bucket, key, VersionId, SHA-256 và kích thước metadata.
2. Mở **Actions → ChainGuard Deploy → Run workflow** trên `main`. Dán toàn bộ JSON vào `cd_input`, bật `verify_only`. Có thể dùng PowerShell trong thư mục vừa giải nén để sao chép JSON một dòng:

   ```powershell
   Get-Content ./cd-input.json -Raw | ConvertFrom-Json | ConvertTo-Json -Compress | Set-Clipboard
   ```

3. Người duyệt chọn **Review deployments → dev → Approve and deploy**. Chế độ này chỉ xác minh, chưa tạo service. Mở `verification.json` trong artifact, kiểm tra `status` là `verified` và `image_digest` khớp release.

### 5. Bật ECS và triển khai

Trong `infra/terraform.tfvars`, đặt `enable_runtime = true`. Gán `app_image_digest` bằng phần **sau dấu `@`** của `image_digest` đã xác minh, gồm `sha256:` và 64 ký tự hex.

```powershell
terraform -chdir=infra plan
terraform -chdir=infra apply
terraform -chdir=infra output
```

Cập nhật bốn biến `ECS_*` trong `dev`. Chạy [Check deploy access](.github/workflows/check-deploy-access.yml) với `check_runtime=true` để kiểm tra quyền đọc ECS và log. Sau đó chạy **ChainGuard Deploy** với cùng `cd_input`, **tắt `verify_only`** và duyệt `dev`.

Một lượt triển khai thành công phải có `deployment-result.json`, task `HEALTHY`, đúng digest và có log CloudWatch. Trong AWS Console, mở **ECS → Clusters → chọn cluster → Services → Tasks** để đối chiếu. Cấu hình mẫu không mở cổng 3000 ra Internet.

## Vận hành

Giữ `cd-input.json` và ARN của template đã chạy tốt cho mỗi phiên bản cần rollback. GitHub lưu artifact của các workflow CI, Release và Deploy trong 7 ngày. Rollback cần image, chữ ký, chứng thực và các phiên bản S3 tương ứng vẫn còn truy cập được.

| Tình huống | Cách xử lý |
|---|---|
| Phát hành phiên bản mới | Merge PR đạt CI → chạy Release trên `main` → chuyển `cd-input.json` mới sang Deploy. CD xác minh lại trước khi cập nhật ECS. |
| Đổi CPU, memory hoặc cấu hình task | Cập nhật [template Terraform](infra/ecs.tf), xem plan rồi apply. Cập nhật `ECS_TASK_DEFINITION_ARN` theo output mới và chạy CD. Terraform quản lý template; CD quản lý revision đang phục vụ. |
| Workflow ở trạng thái `waiting` | Kiểm tra yêu cầu duyệt Environment `dev` và nhánh đã chọn. |
| Xác minh thất bại | Đối chiếu receipt, S3 VersionId, digest, chữ ký và SBOM của cùng release. Nếu đã xóa bucket hoặc ECR, phải phát hành lại. |
| Rollout lỗi | Lưu `deployment-failure.json`, kiểm tra ECS events và log. Đặt `ECS_TASK_DEFINITION_ARN` về template tốt còn `ACTIVE`, chạy lại Deploy với `cd-input.json` của release tốt và `verify_only=false`. Duyệt `dev`, xác nhận revision mới khỏe và đúng digest. |

### Dọn lab

Dừng các workflow đang triển khai và lưu bằng chứng cần giữ. **Dọn `infra` trước, `bootstrap` sau** vì state của `infra` nằm trong bucket do `bootstrap` quản lý.

1. Chạy `terraform -chdir=infra plan -destroy`. ECS service có `prevent_destroy`; chỉ gỡ bảo vệ cho đúng lab cần xóa. Kiểm tra ECR, mọi phiên bản S3 và delete marker trước khi dọn dữ liệu. Không xóa VPC có sẵn.
2. Chạy `terraform -chdir=infra destroy`, kiểm tra `terraform -chdir=infra state list` không còn tài nguyên được quản lý. Kiểm kê thêm các revision do CD đăng ký ngoài Terraform.
3. Sao lưu state cuối, kiểm tra bucket backend không chứa state khác. Gỡ bảo vệ bucket và dọn các phiên bản của lab trước khi chạy `terraform -chdir=bootstrap destroy '-var-file=terraform.tfvars.manual'`. Khôi phục cấu hình bảo vệ nếu đã chỉnh tạm.
