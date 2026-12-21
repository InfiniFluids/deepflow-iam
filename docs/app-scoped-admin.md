# Delegated App-Scoped Admin API (`/api/v1/apps/{service}`)

API quản trị người dùng **ủy quyền theo từng ứng dụng** (`service`), cho phép mỗi ứng dụng (ví dụ `tide_control`) tự xây màn hình quản lý người dùng/quyền **trong đúng phạm vi của mình** mà không cần `is_superuser` và không thể đụng chạm dữ liệu/quyền của ứng dụng khác.

## 1. Xác thực & phân quyền

- Header: `Authorization: Bearer <access_token>` (JWT của `deepflow-iam`).
- Điều kiện được gọi API (fail-closed):
  - `user.is_superuser == true`, **hoặc**
  - Người dùng có quyền hiệu lực `<service>:iam:manage` (ví dụ `tide_control:iam:manage`).
- Giá trị `{service}` phải là slug hợp lệ (`^[a-z][a-z0-9_-]{0,63}$`) và **không được là `global`**.

## 2. Danh sách endpoint

| Method | Path | Mục đích |
| --- | --- | --- |
| `GET` | `/api/v1/apps/{service}/roles` | Liệt kê role có `service == {service}`. |
| `GET` | `/api/v1/apps/{service}/permissions` | Liệt kê permission có `service == {service}`. |
| `GET` | `/api/v1/apps/{service}/users?search=&page=&size=` | Liệt kê user đang có role / permission / resource grant thuộc `{service}`. Trả `roles`, `direct_permissions`, `effective_permissions`, `resource_grants` **chỉ lọc trong `{service}`**. |
| `PUT` | `/api/v1/apps/{service}/users/{user_id}/roles` | Replace **chỉ** role thuộc `{service}` (giữ nguyên role `global` và app khác). Body: `{ "role_codes": ["..."] }`. |
| `PUT` | `/api/v1/apps/{service}/users/{user_id}/permissions` | Replace **chỉ** quyền trực tiếp thuộc `{service}` (giữ nguyên quyền app khác). Body: `{ "permission_codes": ["..."] }`. |
| `PUT` | `/api/v1/apps/{service}/users/{user_id}/grants` | Replace **chỉ** `resource_grants` thuộc `{service}` (giữ nguyên grant app khác). Body: `{ "grants": [{ "service": "{service}", "resource_type": "...", "resource_id": "...", "action": "..." }] }`. |
| `DELETE` | `/api/v1/apps/{service}/users/{user_id}` | Thu hồi toàn bộ role / quyền trực tiếp / grant **thuộc `{service}`** của user. **Không xoá tài khoản gốc khỏi IAM.** |

## 3. Ranh giới an toàn bắt buộc

- **Chặn cross-service (`403`)**: nếu body chứa role, permission, hoặc resource grant thuộc `global` hoặc app khác.
- **Chặn leo thang đặc quyền (`403`)**: non-superuser **không được** cấp/gỡ `<service>:iam:manage` (hoặc role chứa quyền này) hay gỡ quyền của app admin khác qua API này. Quyền `<service>:iam:manage` chỉ do IAM trung tâm (`is_superuser`) cấp/thu hồi.
- **Chặn sai code (`422`)**: nếu truyền role code / permission code không tồn tại.
- **Vòng đời tài khoản toàn cục thuộc IAM**: không có endpoint tạo user, xoá cứng user, đổi mật khẩu, khoá `is_active`, hay sửa `is_superuser` trong `/api/v1/apps/{service}`.
- **Audit log**: mọi thao tác ghi đều lưu vào `audit_logs` (`app.user.roles.replace`, `app.user.permissions.replace`, `app.user.grants.replace`, `app.user.remove`) kèm `service` và `before/after`.

## 4. Onboarding cho một app mới (ví dụ `tide_control`)

1. Trên IAM trung tâm (`is_superuser`), tạo permission `tide_control:iam:manage` với `service = "tide_control"`.
2. Cấp `tide_control:iam:manage` cho tài khoản quản trị ứng dụng (qua quyền trực tiếp hoặc role riêng của `tide_control`).
3. Backend/BFF của app gọi `/api/v1/apps/tide_control/...` bằng Bearer token của người quản trị đó (không dùng tài khoản `is_superuser` trong app).
