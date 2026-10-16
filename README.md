# ChainGuard — Software Supply Chain Security Pipeline

[![CI/CD Security Pipeline](https://github.com/my-org/chainguard/actions/workflows/build-sign.yml/badge.svg)](https://github.com/my-org/chainguard/actions/workflows/build-sign.yml)
[![Cosign Verified](https://img.shields.io/badge/Cosign-Keyless%20Signed-green)](https://sigstore.dev)
[![Terraform](https://img.shields.io/badge/IaC-Terraform-blue)](https://www.terraform.io)

Hệ thống CI/CD bảo mật chuỗi cung ứng phần mềm: Đảm bảo **chỉ những container image được build từ mã nguồn đã kiểm toán, quét sạch lỗ hổng, sinh SBOM, ký số bằng Cosign và xác minh danh tính thành công** mới được phép triển khai lên AWS ECS Fargate.

Mọi image bị thay thế, can thiệp trái phép, chưa ký hoặc vi phạm chính sách bảo mật đều bị **chặn tuyệt đối** trước khi chạm tới môi trường runtime.

---

## 1. Kiến trúc hệ thống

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

### Nguyên tắc cốt lõi:
- **Tham chiếu bằng Digest:** Không bao giờ dùng Docker tag mutable để deploy. Mọi bước sau push đều dùng SHA256 digest (`repo@sha256:...`).
- **Không dùng Static Credentials:** Toàn bộ kết nối giữa GitHub Actions và AWS đều qua OIDC STS tokens.
- **Least Privilege:** Phân tách rõ ràng giữa `chainguard-build-role` (chỉ push ECR, ghi S3) và `chainguard-deploy-role` (chỉ đọc ECR, update ECS).

---

## 2. Cấu trúc Repository

Chi tiết cấu trúc và trách nhiệm từng file được ghi lại tại [REPO_STRUCTURE.md](file:///d:/Code/chainguard/REPO_STRUCTURE.md).

```
chainguard/
├── .github/workflows/
│   ├── build-sign.yml          # CI Pipeline: Build, SBOM, Scan, Policy Gate, Cosign Sign
│   └── deploy.yml              # CD Pipeline: Cosign Verify, Deploy ECS
├── app/                        # Ứng dụng mẫu Node.js
│   ├── src/index.js            # HTTP Server với health check
│   ├── package.json
│   ├── package-lock.json
│   └── Dockerfile              # Multi-stage build, Non-root user
├── infra/                      # Terraform Infrastructure as Code
│   ├── ecr.tf                  # ECR repo (immutable tags, scan on push)
│   ├── ecs.tf                  # ECS Cluster & Fargate Service
│   ├── iam_oidc.tf             # GitHub OIDC Provider & 2 IAM Roles
│   ├── s3_metadata.tf          # S3 Metadata bucket (versioning, private)
│   ├── task-definition.json    # Task definition template cho CD
│   ├── variables.tf
│   ├── outputs.tf
│   └── providers.tf
├── policy/                     # Security Policy as Code
│   ├── policy.yaml             # Ngưỡng chấp nhận CVE, yêu cầu SBOM
│   └── check_policy.py         # Script kiểm tra kết quả Trivy & SBOM
├── scripts/                    # Scripts tự động hoá & Demo
│   ├── tamper_demo.sh          # Giả lập các kịch bản tấn công
│   └── write_metadata.py       # Xuất và đẩy release record lên S3
├── docs/                       # Tài liệu & media demo
├── ChainGuard.md               # Tài liệu đặc tả kỹ thuật chi tiết
├── REPO_STRUCTURE.md           # Giải trình cấu trúc repository
└── README.md                   # Tài liệu dự án
```

---

## 3. Tech Stack

| Thành phần | Công nghệ | Mục đích |
|---|---|---|
| **CI/CD** | GitHub Actions | Tự động hóa pipeline CI/CD |
| **Container Engine** | Docker Buildx | Đóng gói ứng dụng multi-stage |
| **SBOM Generator** | Syft (Anchore) | Sinh Software Bill of Materials (SPDX JSON) |
| **Security Scanner** | Trivy (Aqua Security) | Quét lỗ hổng dependency và container image |
| **Artifact Signing** | Cosign (Sigstore) | Ký số keyless và đính kèm SBOM attestation |
| **Container Registry** | AWS ECR | Lưu trữ immutable container images |
| **Compute Runtime** | AWS ECS Fargate | Chạy ứng dụng an toàn không cần quản lý máy chủ |
| **Authentication** | GitHub OIDC + AWS IAM | Cấp quyền động không dùng AWS Access Key tĩnh |
| **Audit Trail** | AWS S3 | Lưu trữ Release Records có versioning |
| **IaC** | Terraform | Quản lý toàn bộ hạ tầng đám mây |

---

## 4. Hướng dẫn cài đặt & Triển khai

### Bước 1: Khởi tạo hạ tầng bằng Terraform
```bash
cd infra
terraform init
terraform plan
terraform apply -auto-approve
```
Sau khi apply thành công, lấy các giá trị từ output để cấu hình GitHub Repository Variables:
- `AWS_BUILD_ROLE_ARN`: ARN của `chainguard-build-role`
- `AWS_DEPLOY_ROLE_ARN`: ARN của `chainguard-deploy-role`
- `METADATA_S3_BUCKET`: Tên S3 bucket lưu metadata
- `ECR_REGISTRY_URL`: URL của ECR registry

### Bước 2: Kiểm thử cục bộ
Chạy ứng dụng và quét mã nguồn `app/` bằng Trivy (yêu cầu Docker):
```bash
docker compose up --build app
docker compose run --build --rm trivy
```
Trivy tải cơ sở dữ liệu CVE lần đầu, lưu trong volume `trivy-cache`; lệnh quét trả mã lỗi 1 nếu phát hiện lỗ hổng HIGH hoặc CRITICAL. Scanner chỉ chạy khi gọi riêng, không ngăn ứng dụng khởi động.

Kiểm tra policy gate cục bộ:
```bash
# Kiểm tra policy với báo cáo mẫu
python policy/check_policy.py --trivy tests/fixtures/sample-trivy.json --sbom tests/fixtures/sample-sbom.json --policy policy/policy.yaml
```

---

## 5. Kịch bản Demo Tấn công Giả lập (Tamper Proof)

Sử dụng script [scripts/tamper_demo.sh](file:///d:/Code/chainguard/scripts/tamper_demo.sh) để diễn tập các kịch bản:

| Kịch bản | Thao tác thực hiện | Kết quả mong đợi |
|---|---|---|
| **A. Luồng hợp lệ** | Push code sạch lên `main` | Build → Scan → Ký → Verify → Deploy thành công |
| **B. Image chưa ký** | Build image bằng tay, đẩy thẳng ECR | `cosign verify` báo *no signatures found* → **Chặn deploy** |
| **C. Ký sai danh tính** | Ký bằng tài khoản/workflow khác | Chữ ký không khớp OIDC identity regexp → **Chặn deploy** |
| **D. Lỗ hổng CRITICAL** | Đưa package dính CVE Critical vào app | Policy Gate trả mã lỗi 1 → **Chặn ký và đẩy ECR** |
| **E. Thiếu SBOM** | Không sinh tệp SBOM | Policy Gate trả mã lỗi 1 do thiếu SBOM bắt buộc |

Chạy demo:
```bash
bash scripts/tamper_demo.sh 1   # Chạy Kịch bản B (Image chưa ký)
bash scripts/tamper_demo.sh 3   # Chạy Kịch bản D (CVE Critical)
```

---

## 6. Threat Model (Mô hình đe dọa)

### Hệ thống phòng thủ được gì:
- **Registry Tampering:** Kẻ tấn công có quyền push ECR tự do không thể ghi đè image tag (nhờ ECR immutable tag) và không thể deploy lên production nếu không có chữ ký hợp lệ từ CI workflow.
- **Compromised Dependencies:** Ngăn chặn các thư viện bên thứ 3 chứa CVE CRITICAL lọt vào môi trường chạy.
- **Stale/Phantom Images:** Mọi image triển khai đều có release record lưu tại S3 để đối soát ngược về commit SHA, người phê duyệt và kết quả kiểm tra.
- **Credential Leakage:** Không có bất kỳ AWS access key bí mật nào nằm trong GitHub Secrets.

### Giới hạn giải pháp:
- ECS Fargate hiện tại không có native admission controller như EKS + Kyverno, vì vậy chốt chặn nằm ở pipeline CD. Quyền cập nhật ECS service (`ecs:UpdateService`) cần được khóa chặt chỉ cấp cho `chainguard-deploy-role`.
