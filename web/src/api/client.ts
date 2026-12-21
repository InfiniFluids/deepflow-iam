import type {
  AuditLogView,
  AuthMeResponse,
  CatalogSyncResponse,
  ChangePasswordRequest,
  PaginatedResponse,
  PermissionCreateRequest,
  PermissionView,
  ResourceCatalogView,
  ResourceGrantInput,
  ResourceGrantView,
  RoleCreateRequest,
  RoleView,
  StatusMessageResponse,
  TokenResponse,
  UserCreateRequest,
  UserPatchRequest,
  UserPermissionsView,
  UserView,
} from "./generated";

export type {
  AuditLogView,
  AuthMeResponse,
  CatalogSyncResponse,
  ChangePasswordRequest,
  PaginatedResponse,
  PermissionCreateRequest,
  PermissionView,
  ResourceCatalogView,
  ResourceGrantInput,
  ResourceGrantView,
  RoleCreateRequest,
  RoleView,
  StatusMessageResponse,
  TokenResponse,
  UserCreateRequest,
  UserPatchRequest,
  UserPermissionsView,
  UserView,
};

const API_BASE = (import.meta.env.VITE_IAM_API_URL as string | undefined) || "";
const TOKEN_STORAGE_KEY = "deepflow_iam_access_token";
const REFRESH_STORAGE_KEY = "deepflow_iam_refresh_token";

export function getStoredToken(): string | null {
  return localStorage.getItem(TOKEN_STORAGE_KEY);
}

export function getStoredRefreshToken(): string | null {
  return localStorage.getItem(REFRESH_STORAGE_KEY);
}

export function setStoredToken(token: string | null, refreshToken?: string | null): void {
  if (token) {
    localStorage.setItem(TOKEN_STORAGE_KEY, token);
  } else {
    localStorage.removeItem(TOKEN_STORAGE_KEY);
  }
  if (refreshToken) {
    localStorage.setItem(REFRESH_STORAGE_KEY, refreshToken);
  } else if (refreshToken === null || token === null) {
    localStorage.removeItem(REFRESH_STORAGE_KEY);
  }
}

async function requestJson<T>(path: string, init?: RequestInit): Promise<T> {
  const token = getStoredToken();
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    ...(token ? { Authorization: `Bearer ${token}` } : {}),
  };
  const resp = await fetch(`${API_BASE}${path}`, {
    ...init,
    headers: {
      ...headers,
      ...(init?.headers as Record<string, string> | undefined),
    },
  });
  if (!resp.ok) {
    let detail = `Request failed (${resp.status})`;
    try {
      const body = (await resp.json()) as { detail?: string };
      if (body.detail) detail = body.detail;
    } catch {
      // ignore non-JSON error bodies
    }
    throw new Error(detail);
  }
  if (resp.status === 204) {
    return undefined as T;
  }
  return (await resp.json()) as T;
}

export function login(username: string, password: string): Promise<TokenResponse> {
  return requestJson("/api/v1/auth/login", {
    method: "POST",
    body: JSON.stringify({ username, password }),
  });
}

export function logout(refreshToken: string): Promise<StatusMessageResponse> {
  return requestJson("/api/v1/auth/logout", {
    method: "POST",
    body: JSON.stringify({ refresh_token: refreshToken }),
  });
}

export function changePassword(input: ChangePasswordRequest): Promise<StatusMessageResponse> {
  return requestJson("/api/v1/auth/change-password", {
    method: "POST",
    body: JSON.stringify(input),
  });
}

export function fetchMe(): Promise<AuthMeResponse> {
  return requestJson("/api/v1/auth/me");
}

export interface UserEffectivePermissionsView {
  user_id: string;
  username: string;
  is_superuser: boolean;
  role_codes: string[];
  role_permissions: string[];
  direct_permissions: string[];
  effective_permissions: string[];
}

export interface UserListFilters {
  search?: string;
  is_active?: boolean;
  is_superuser?: boolean;
  role_code?: string;
  service?: string;
}

export function fetchUsers(
  page = 1,
  size = 20,
  filters?: UserListFilters,
): Promise<PaginatedResponse<UserView>> {
  const params = new URLSearchParams({ page: String(page), size: String(size) });
  if (filters?.search?.trim()) params.set("search", filters.search.trim());
  if (filters?.is_active !== undefined) params.set("is_active", String(filters.is_active));
  if (filters?.is_superuser !== undefined) params.set("is_superuser", String(filters.is_superuser));
  if (filters?.role_code) params.set("role_code", filters.role_code);
  if (filters?.service) params.set("service", filters.service);
  return requestJson(`/api/v1/users?${params.toString()}`);
}

export function fetchUserEffectivePermissions(
  userId: string,
): Promise<UserEffectivePermissionsView> {
  return requestJson(`/api/v1/users/${encodeURIComponent(userId)}/effective-permissions`);
}

export function createUser(input: UserCreateRequest): Promise<UserView> {
  return requestJson("/api/v1/users", {
    method: "POST",
    body: JSON.stringify(input),
  });
}

export function patchUser(userId: string, input: UserPatchRequest): Promise<UserView> {
  return requestJson(`/api/v1/users/${encodeURIComponent(userId)}`, {
    method: "PATCH",
    body: JSON.stringify(input),
  });
}

export function replaceUserRoles(userId: string, roleCodes: string[]): Promise<UserView> {
  return requestJson(`/api/v1/users/${encodeURIComponent(userId)}/roles`, {
    method: "PUT",
    body: JSON.stringify({ role_codes: roleCodes }),
  });
}

export function fetchUserGrants(
  userId: string,
  page = 1,
  size = 100,
): Promise<PaginatedResponse<ResourceGrantView>> {
  return requestJson(`/api/v1/users/${encodeURIComponent(userId)}/grants?page=${page}&size=${size}`);
}

export function replaceUserGrants(
  userId: string,
  grants: ResourceGrantInput[],
): Promise<PaginatedResponse<ResourceGrantView>> {
  return requestJson(`/api/v1/users/${encodeURIComponent(userId)}/grants`, {
    method: "PUT",
    body: JSON.stringify({ grants }),
  });
}

export function fetchUserPermissions(userId: string): Promise<UserPermissionsView> {
  return requestJson(`/api/v1/users/${encodeURIComponent(userId)}/permissions`);
}

export function replaceUserPermissions(
  userId: string,
  permissionCodes: string[],
): Promise<UserPermissionsView> {
  return requestJson(`/api/v1/users/${encodeURIComponent(userId)}/permissions`, {
    method: "PUT",
    body: JSON.stringify({ permission_codes: permissionCodes }),
  });
}

export function fetchRoles(
  page = 1,
  size = 50,
  service?: string,
  search?: string,
): Promise<PaginatedResponse<RoleView>> {
  const params = new URLSearchParams({ page: String(page), size: String(size) });
  if (service) params.set("service", service);
  if (search?.trim()) params.set("search", search.trim());
  return requestJson(`/api/v1/roles?${params.toString()}`);
}

export function createRole(input: RoleCreateRequest): Promise<RoleView> {
  return requestJson("/api/v1/roles", {
    method: "POST",
    body: JSON.stringify(input),
  });
}

export function replaceRolePermissions(
  roleId: string,
  permissionCodes: string[],
): Promise<RoleView> {
  return requestJson(`/api/v1/roles/${encodeURIComponent(roleId)}/permissions`, {
    method: "PUT",
    body: JSON.stringify({ permission_codes: permissionCodes }),
  });
}

export function fetchPermissions(
  page = 1,
  size = 100,
  service?: string,
  search?: string,
): Promise<PaginatedResponse<PermissionView>> {
  const params = new URLSearchParams({ page: String(page), size: String(size) });
  if (service) params.set("service", service);
  if (search?.trim()) params.set("search", search.trim());
  return requestJson(`/api/v1/permissions?${params.toString()}`);
}

export function createPermission(input: PermissionCreateRequest): Promise<PermissionView> {
  return requestJson("/api/v1/permissions", {
    method: "POST",
    body: JSON.stringify(input),
  });
}

export function fetchCatalogResources(
  page = 1,
  size = 100,
  service?: string,
  resourceType?: string,
): Promise<PaginatedResponse<ResourceCatalogView>> {
  const params = new URLSearchParams({ page: String(page), size: String(size) });
  if (service) params.set("service", service);
  if (resourceType) params.set("resource_type", resourceType);
  return requestJson(`/api/v1/catalog/resources?${params.toString()}`);
}

export function syncTurbineCatalog(): Promise<CatalogSyncResponse> {
  return requestJson("/api/v1/catalog/sync/turbine", { method: "POST" });
}

export function fetchAuditLogs(
  page = 1,
  size = 20,
  action?: string,
  actorUsername?: string,
): Promise<PaginatedResponse<AuditLogView>> {
  const params = new URLSearchParams({ page: String(page), size: String(size) });
  if (action) params.set("action", action);
  if (actorUsername) params.set("actor_username", actorUsername);
  return requestJson(`/api/v1/audit-logs?${params.toString()}`);
}
