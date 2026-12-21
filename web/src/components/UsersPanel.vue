<script setup lang="ts">
import { computed, h, onMounted, reactive, ref } from "vue";
import {
  BpBadge,
  BpCheckbox,
  BpConfirmDialog,
  BpDataTable,
  BpEmptyState,
  BpInput,
  BpSelect,
  BpSwitch,
  BpTextarea,
  BpToolbar,
} from "@deepflow/blueprint/vue";
import {
  NButton,
  NCard,
  NCheckboxGroup,
  NForm,
  NFormItem,
  NModal,
  NSpace,
  NTag,
  useMessage,
  type DataTableColumns,
} from "naive-ui";
import {
  createUser,
  fetchCatalogResources,
  fetchPermissions,
  fetchRoles,
  fetchUserEffectivePermissions,
  fetchUserGrants,
  fetchUserPermissions,
  fetchUsers,
  patchUser,
  replaceUserGrants,
  replaceUserPermissions,
  replaceUserRoles,
  type PermissionView,
  type ResourceCatalogView,
  type ResourceGrantInput,
  type RoleView,
  type UserEffectivePermissionsView,
  type UserView,
} from "../api/client";

const message = useMessage();

const loading = ref(false);
const users = ref<UserView[]>([]);
const roles = ref<RoleView[]>([]);
const allPermissions = ref<PermissionView[]>([]);
const catalog = ref<ResourceCatalogView[]>([]);

const searchFilter = ref("");
const activeFilter = ref<string | null>(null);
const roleFilter = ref<string | null>(null);
const serviceFilter = ref<string | null>(null);

const pagination = reactive({
  page: 1,
  pageSize: 20,
  itemCount: 0,
  showSizePicker: true,
  pageSizes: [20, 50, 100],
});

const showDisableConfirm = ref(false);
const pendingDisableUser = ref<UserView | null>(null);

const showEffectiveModal = ref(false);
const loadingEffective = ref(false);
const effectiveData = ref<UserEffectivePermissionsView | null>(null);

const showCreateModal = ref(false);
const creating = ref(false);
const createForm = reactive({
  username: "",
  full_name: "",
  email: "",
  organization: "",
  job_title: "",
  phone: "",
  notes: "",
  password: "",
  is_superuser: false,
  role_codes: [] as string[],
});

const showEditModal = ref(false);
const savingEdit = ref(false);
const editForm = reactive({
  full_name: "",
  email: "",
  organization: "",
  job_title: "",
  phone: "",
  notes: "",
  new_password: "",
  is_superuser: false,
});

const showRolesModal = ref(false);
const savingRoles = ref(false);
const targetUser = ref<UserView | null>(null);
const selectedRoleCodes = ref<string[]>([]);

const showDirectPermsModal = ref(false);
const savingDirectPerms = ref(false);
const selectedDirectPermCodes = ref<string[]>([]);

const showGrantsModal = ref(false);
const savingGrants = ref(false);
const grantRows = ref<ResourceGrantInput[]>([]);
const newGrant = reactive<ResourceGrantInput>({
  service: "turbine",
  resource_type: "lake",
  resource_id: "",
  action: "read",
});

const roleOptions = computed(() =>
  roles.value.map((r) => ({ label: `${r.name} (${r.code})`, value: r.code })),
);

const serviceOptions = computed(() => {
  const set = new Set<string>(["global"]);
  for (const r of roles.value) {
    if (r.service) set.add(r.service);
  }
  for (const c of catalog.value) {
    if (c.service) set.add(c.service);
  }
  return Array.from(set)
    .sort()
    .map((s) => ({ label: s, value: s }));
});

const activeFilterOptions = [
  { label: "Active", value: "true" },
  { label: "Inactive", value: "false" },
];

const catalogResourceOptions = computed(() => {
  const opts = catalog.value.map((c) => ({
    label: `${c.display_name} (${c.resource_type}:${c.resource_id})`,
    value: c.resource_id,
    service: c.service,
    resource_type: c.resource_type,
  }));
  opts.unshift({
    label: "All resources (*)",
    value: "*",
    service: newGrant.service || "turbine",
    resource_type: newGrant.resource_type,
  });
  return opts;
});

const actionOptions = [
  { label: "read", value: "read" },
  { label: "write", value: "write" },
  { label: "admin", value: "admin" },
  { label: "*", value: "*" },
];

async function loadAll(): Promise<void> {
  loading.value = true;
  try {
    const [uRes, rRes, cRes] = await Promise.all([
      fetchUsers(pagination.page, pagination.pageSize, {
        search: searchFilter.value,
        is_active: activeFilter.value === null ? undefined : activeFilter.value === "true",
        role_code: roleFilter.value || undefined,
        service: serviceFilter.value || undefined,
      }),
      fetchRoles(1, 100),
      fetchCatalogResources(1, 200),
    ]);
    users.value = uRes.data;
    pagination.itemCount = uRes.total;
    roles.value = rRes.data;
    catalog.value = cRes.data;
  } catch (err) {
    message.error(err instanceof Error ? err.message : "Could not load users.");
  } finally {
    loading.value = false;
  }
}

function applyFilters(): void {
  pagination.page = 1;
  void loadAll();
}

async function openEffectiveModal(row: UserView): Promise<void> {
  targetUser.value = row;
  effectiveData.value = null;
  showEffectiveModal.value = true;
  loadingEffective.value = true;
  try {
    effectiveData.value = await fetchUserEffectivePermissions(row.id);
  } catch (err) {
    message.error(err instanceof Error ? err.message : "Could not load effective permissions.");
  } finally {
    loadingEffective.value = false;
  }
}

function openCreateUser(): void {
  createForm.username = "";
  createForm.full_name = "";
  createForm.email = "";
  createForm.organization = "";
  createForm.job_title = "";
  createForm.phone = "";
  createForm.notes = "";
  createForm.password = "";
  createForm.is_superuser = false;
  createForm.role_codes = [];
  showCreateModal.value = true;
}

async function handleCreateUser(): Promise<void> {
  creating.value = true;
  try {
    await createUser({
      username: createForm.username.trim(),
      full_name: createForm.full_name.trim(),
      email: createForm.email.trim() || null,
      organization: createForm.organization.trim() || null,
      job_title: createForm.job_title.trim() || null,
      phone: createForm.phone.trim() || null,
      notes: createForm.notes.trim() || null,
      password: createForm.password,
      is_superuser: createForm.is_superuser,
      role_codes: createForm.role_codes,
    });
    showCreateModal.value = false;
    message.success("User created.");
    await loadAll();
  } catch (err) {
    message.error(err instanceof Error ? err.message : "Could not create user.");
  } finally {
    creating.value = false;
  }
}

function openEditModal(row: UserView): void {
  targetUser.value = row;
  editForm.full_name = row.full_name || "";
  editForm.email = row.email || "";
  editForm.organization = row.organization || "";
  editForm.job_title = row.job_title || "";
  editForm.phone = row.phone || "";
  editForm.notes = row.notes || "";
  editForm.new_password = "";
  editForm.is_superuser = row.is_superuser;
  showEditModal.value = true;
}

async function handleSaveEdit(): Promise<void> {
  if (!targetUser.value) return;
  if (editForm.new_password && editForm.new_password.length < 6) {
    message.warning("New password must be at least 6 characters.");
    return;
  }
  savingEdit.value = true;
  try {
    await patchUser(targetUser.value.id, {
      full_name: editForm.full_name.trim(),
      email: editForm.email.trim() || null,
      organization: editForm.organization.trim() || null,
      job_title: editForm.job_title.trim() || null,
      phone: editForm.phone.trim() || null,
      notes: editForm.notes.trim() || null,
      password: editForm.new_password || null,
      is_superuser: editForm.is_superuser,
    });
    showEditModal.value = false;
    message.success(`Updated user ${targetUser.value.username}.`);
    await loadAll();
  } catch (err) {
    message.error(err instanceof Error ? err.message : "Could not update user.");
  } finally {
    savingEdit.value = false;
  }
}

async function handleToggleActive(row: UserView, isActive: boolean): Promise<void> {
  if (!isActive) {
    pendingDisableUser.value = row;
    showDisableConfirm.value = true;
    return;
  }
  try {
    await patchUser(row.id, { is_active: true });
    message.success(`Activated ${row.username}.`);
    await loadAll();
  } catch (err) {
    message.error(err instanceof Error ? err.message : "Could not update user.");
  }
}

async function confirmDisableUser(): Promise<void> {
  const row = pendingDisableUser.value;
  showDisableConfirm.value = false;
  pendingDisableUser.value = null;
  if (!row) return;
  try {
    await patchUser(row.id, { is_active: false });
    message.success(`Deactivated ${row.username}.`);
    await loadAll();
  } catch (err) {
    message.error(err instanceof Error ? err.message : "Could not deactivate user.");
  }
}

function openRolesModal(row: UserView): void {
  targetUser.value = row;
  selectedRoleCodes.value = [...row.roles];
  showRolesModal.value = true;
}

async function handleSaveRoles(): Promise<void> {
  if (!targetUser.value) return;
  savingRoles.value = true;
  try {
    await replaceUserRoles(targetUser.value.id, selectedRoleCodes.value);
    showRolesModal.value = false;
    message.success(`Updated roles for ${targetUser.value.username}.`);
    await loadAll();
  } catch (err) {
    message.error(err instanceof Error ? err.message : "Could not save roles.");
  } finally {
    savingRoles.value = false;
  }
}

const directPermOptions = computed(() =>
  allPermissions.value.map((p) => ({ label: `${p.code} (${p.service})`, value: p.code })),
);

async function openDirectPermsModal(row: UserView): Promise<void> {
  targetUser.value = row;
  selectedDirectPermCodes.value = [];
  showDirectPermsModal.value = true;
  try {
    const [pList, cur] = await Promise.all([
      allPermissions.value.length ? Promise.resolve({ data: allPermissions.value }) : fetchPermissions(1, 200),
      fetchUserPermissions(row.id),
    ]);
    allPermissions.value = pList.data;
    selectedDirectPermCodes.value = [...cur.permission_codes];
  } catch (err) {
    message.error(err instanceof Error ? err.message : "Could not load direct permissions.");
  }
}

async function handleSaveDirectPerms(): Promise<void> {
  if (!targetUser.value) return;
  savingDirectPerms.value = true;
  try {
    await replaceUserPermissions(targetUser.value.id, selectedDirectPermCodes.value);
    showDirectPermsModal.value = false;
    message.success(`Saved direct permissions for ${targetUser.value.username}.`);
  } catch (err) {
    message.error(err instanceof Error ? err.message : "Could not save direct permissions.");
  } finally {
    savingDirectPerms.value = false;
  }
}

async function openGrantsModal(row: UserView): Promise<void> {
  targetUser.value = row;
  newGrant.resource_id = catalog.value[0]?.resource_id ?? "*";
  showGrantsModal.value = true;
  try {
    const res = await fetchUserGrants(row.id, 1, 100);
    grantRows.value = res.data.map((g) => ({
      service: g.service,
      resource_type: g.resource_type,
      resource_id: g.resource_id,
      action: g.action,
    }));
  } catch (err) {
    message.error(err instanceof Error ? err.message : "Could not load resource grants.");
  }
}

function addGrantRow(): void {
  const rid = newGrant.resource_id.trim();
  if (!rid) return;
  const exists = grantRows.value.some(
    (g) =>
      g.service === newGrant.service &&
      g.resource_type === newGrant.resource_type &&
      g.resource_id === rid &&
      g.action === newGrant.action,
  );
  if (!exists) {
    grantRows.value.push({
      service: newGrant.service,
      resource_type: newGrant.resource_type,
      resource_id: rid,
      action: newGrant.action,
    });
  }
}

function removeGrantRow(index: number): void {
  grantRows.value.splice(index, 1);
}

async function handleSaveGrants(): Promise<void> {
  if (!targetUser.value) return;
  savingGrants.value = true;
  try {
    await replaceUserGrants(targetUser.value.id, grantRows.value);
    showGrantsModal.value = false;
    message.success(`Saved resource grants for ${targetUser.value.username}.`);
  } catch (err) {
    message.error(err instanceof Error ? err.message : "Could not save resource grants.");
  } finally {
    savingGrants.value = false;
  }
}

const columns: DataTableColumns<UserView> = [
  {
    title: "Username",
    key: "username",
    width: 140,
    render: (r) => h("span", { style: "font-family: monospace" }, r.username),
  },
  {
    title: "Profile",
    key: "full_name",
    render: (r) =>
      h("div", { style: "line-height: 1.35" }, [
        h("div", { style: "font-weight: 600" }, r.full_name || r.username),
        ...(r.email || r.organization || r.phone
          ? [
              h(
                "div",
                { style: "font-size: 12px; opacity: 0.72" },
                [r.email, r.organization, r.phone].filter(Boolean).join(" · "),
              ),
            ]
          : []),
      ]),
  },
  {
    title: "Roles",
    key: "roles",
    render: (r) =>
      h(NSpace, { size: 4, wrap: true }, () => [
        ...(r.is_superuser
          ? [h(BpBadge, { tone: "warn", symbol: "▲" }, () => "superuser")]
          : []),
        ...r.roles.map((code) => h(BpBadge, { tone: "info", symbol: "●" }, () => code)),
      ]),
  },
  {
    title: "Active",
    key: "is_active",
    width: 85,
    render: (r) =>
      h(BpSwitch, {
        value: r.is_active,
        onUpdateValue: (val: boolean) => handleToggleActive(rowOrFail(r), val),
      }),
  },
  {
    title: "Actions",
    key: "actions",
    width: 370,
    render: (r) =>
      h(NSpace, { size: 6 }, () => [
        h(NButton, { size: "small", secondary: true, onClick: () => openEditModal(r) }, () => "Edit"),
        h(NButton, { size: "small", secondary: true, onClick: () => openRolesModal(r) }, () => "Roles"),
        h(
          NButton,
          { size: "small", secondary: true, onClick: () => openDirectPermsModal(r) },
          () => "Perms",
        ),
        h(
          NButton,
          { size: "small", secondary: true, onClick: () => openEffectiveModal(r) },
          () => "Effective",
        ),
        h(NButton, { size: "small", secondary: true, onClick: () => openGrantsModal(r) }, () => "Grants"),
      ]),
  },
];

function rowOrFail(row: UserView): UserView {
  return row;
}

onMounted(() => {
  void loadAll();
});
</script>

<template>
  <NCard size="small">
    <NSpace vertical :size="12">
      <BpToolbar>
        <NSpace :size="8" align="center" wrap>
          <BpInput
            v-model:value="searchFilter"
            clearable
            size="small"
            placeholder="Search username, name, email"
            style="width: 220px"
            @keyup.enter="applyFilters"
            @clear="applyFilters"
          />
          <BpSelect
            v-model:value="activeFilter"
            clearable
            size="small"
            placeholder="Status"
            :options="activeFilterOptions"
            style="width: 120px"
            @update:value="applyFilters"
          />
          <BpSelect
            v-model:value="roleFilter"
            clearable
            filterable
            size="small"
            placeholder="Role"
            :options="roleOptions"
            style="width: 170px"
            @update:value="applyFilters"
          />
          <BpSelect
            v-model:value="serviceFilter"
            clearable
            filterable
            size="small"
            placeholder="App / Service"
            :options="serviceOptions"
            style="width: 150px"
            @update:value="applyFilters"
          />
          <NButton size="small" secondary @click="applyFilters">Refresh</NButton>
        </NSpace>
        <NButton size="small" type="primary" @click="openCreateUser">Create User</NButton>
      </BpToolbar>

      <BpEmptyState
        v-if="!loading && users.length === 0"
        title="No users found"
        description="Adjust your search/filters or create a new account."
      />
      <BpDataTable
        v-else
        remote
        :loading="loading"
        :columns="columns"
        :data="users"
        :pagination="pagination"
        :row-key="(row: UserView) => row.id"
        @update:page="(p: number) => { pagination.page = p; loadAll(); }"
        @update:page-size="(s: number) => { pagination.pageSize = s; pagination.page = 1; loadAll(); }"
      />
    </NSpace>

    <NModal v-model:show="showCreateModal" preset="card" title="Create User" style="max-width: 480px">
      <NForm label-placement="top">
        <NFormItem label="Username">
          <BpInput v-model:value="createForm.username" placeholder="operator_01" />
        </NFormItem>
        <NFormItem label="Full Name">
          <BpInput v-model:value="createForm.full_name" placeholder="Nguyen Van A" />
        </NFormItem>
        <NFormItem label="Email">
          <BpInput v-model:value="createForm.email" placeholder="user@example.com" />
        </NFormItem>
        <NFormItem label="Organization">
          <BpInput v-model:value="createForm.organization" placeholder="Department / Unit" />
        </NFormItem>
        <NFormItem label="Job Title">
          <BpInput v-model:value="createForm.job_title" placeholder="Operator / Engineer" />
        </NFormItem>
        <NFormItem label="Phone">
          <BpInput v-model:value="createForm.phone" placeholder="+84 ..." />
        </NFormItem>
        <NFormItem label="Notes">
          <BpTextarea v-model:value="createForm.notes" :rows="3" placeholder="Optional notes" />
        </NFormItem>
        <NFormItem label="Password (min 6 characters)">
          <BpInput v-model:value="createForm.password" type="password" show-password-on="click" />
        </NFormItem>
        <NFormItem label="Roles">
          <BpSelect v-model:value="createForm.role_codes" multiple :options="roleOptions" />
        </NFormItem>
        <NFormItem label="Administrator">
          <BpSwitch v-model:value="createForm.is_superuser" />
        </NFormItem>
        <NSpace justify="end">
          <NButton @click="showCreateModal = false">Cancel</NButton>
          <NButton type="primary" :loading="creating" @click="handleCreateUser">Create</NButton>
        </NSpace>
      </NForm>
    </NModal>

    <NModal
      v-model:show="showEditModal"
      preset="card"
      :title="`Edit User: ${targetUser?.username || ''}`"
      style="max-width: 500px"
    >
      <NForm label-placement="top">
        <NFormItem label="Full Name">
          <BpInput v-model:value="editForm.full_name" placeholder="Nguyen Van A" />
        </NFormItem>
        <NFormItem label="Email">
          <BpInput v-model:value="editForm.email" placeholder="user@example.com" />
        </NFormItem>
        <NFormItem label="Organization">
          <BpInput v-model:value="editForm.organization" placeholder="Department / Unit" />
        </NFormItem>
        <NFormItem label="Job Title">
          <BpInput v-model:value="editForm.job_title" placeholder="Operator / Engineer" />
        </NFormItem>
        <NFormItem label="Phone">
          <BpInput v-model:value="editForm.phone" placeholder="+84 ..." />
        </NFormItem>
        <NFormItem label="Notes">
          <BpTextarea v-model:value="editForm.notes" :rows="3" placeholder="Optional notes" />
        </NFormItem>
        <NFormItem label="Reset Password (leave blank to keep current)">
          <BpInput
            v-model:value="editForm.new_password"
            type="password"
            show-password-on="click"
            placeholder="Min 6 characters"
          />
        </NFormItem>
        <NFormItem label="Administrator">
          <BpSwitch v-model:value="editForm.is_superuser" />
        </NFormItem>
        <NSpace justify="end">
          <NButton @click="showEditModal = false">Cancel</NButton>
          <NButton type="primary" :loading="savingEdit" @click="handleSaveEdit">Save</NButton>
        </NSpace>
      </NForm>
    </NModal>

    <NModal
      v-model:show="showRolesModal"
      preset="card"
      :title="`Roles: ${targetUser?.username || ''}`"
      style="max-width: 460px"
    >
      <NSpace vertical :size="16">
        <NCheckboxGroup v-model:value="selectedRoleCodes">
          <NSpace vertical :size="8">
            <BpCheckbox v-for="opt in roleOptions" :key="opt.value" :value="opt.value">
              {{ opt.label }}
            </BpCheckbox>
          </NSpace>
        </NCheckboxGroup>
        <NSpace justify="end">
          <NButton @click="showRolesModal = false">Cancel</NButton>
          <NButton type="primary" :loading="savingRoles" @click="handleSaveRoles">Save Roles</NButton>
        </NSpace>
      </NSpace>
    </NModal>

    <NModal
      v-model:show="showDirectPermsModal"
      preset="card"
      :title="`Direct Permissions: ${targetUser?.username || ''}`"
      style="max-width: 520px"
    >
      <NSpace vertical :size="16">
        <div style="max-height: 360px; overflow-y: auto">
          <NCheckboxGroup v-model:value="selectedDirectPermCodes">
            <NSpace vertical :size="8">
              <BpCheckbox v-for="opt in directPermOptions" :key="opt.value" :value="opt.value">
                {{ opt.label }}
              </BpCheckbox>
            </NSpace>
          </NCheckboxGroup>
        </div>
        <NSpace justify="end">
          <NButton @click="showDirectPermsModal = false">Cancel</NButton>
          <NButton type="primary" :loading="savingDirectPerms" @click="handleSaveDirectPerms">
            Save Permissions
          </NButton>
        </NSpace>
      </NSpace>
    </NModal>

    <NModal
      v-model:show="showGrantsModal"
      preset="card"
      :title="`Resource Grants: ${targetUser?.username || ''}`"
      style="max-width: 620px"
    >
      <NSpace vertical :size="12">
        <NSpace :size="8" align="center" wrap>
          <BpSelect
            v-model:value="newGrant.resource_id"
            filterable
            tag
            size="small"
            placeholder="Select or type resource ID"
            :options="catalogResourceOptions"
            style="width: 280px"
          />
          <BpSelect
            v-model:value="newGrant.action"
            size="small"
            :options="actionOptions"
            style="width: 110px"
          />
          <NButton size="small" secondary @click="addGrantRow">Add Grant</NButton>
        </NSpace>

        <NSpace v-if="grantRows.length > 0" :size="6" wrap>
          <NTag
            v-for="(g, idx) in grantRows"
            :key="`${g.service}:${g.resource_type}:${g.resource_id}:${g.action}`"
            closable
            size="small"
            type="info"
            @close="removeGrantRow(idx)"
          >
            {{ g.service }} / {{ g.resource_type }}:{{ g.resource_id }} ({{ g.action }})
          </NTag>
        </NSpace>

        <NSpace justify="end">
          <NButton @click="showGrantsModal = false">Cancel</NButton>
          <NButton type="primary" :loading="savingGrants" @click="handleSaveGrants">Save Grants</NButton>
        </NSpace>
      </NSpace>
    </NModal>
    <BpConfirmDialog
      v-model:show="showDisableConfirm"
      title="Deactivate User"
      :message="`Deactivate '${pendingDisableUser?.username || ''}'? They will be unable to sign in to any connected app.`"
      confirm-label="Deactivate"
      cancel-label="Cancel"
      danger
      @confirm="confirmDisableUser"
    />

    <NModal
      v-model:show="showEffectiveModal"
      preset="card"
      :title="`Effective Permissions: ${targetUser?.username || ''}`"
      style="max-width: 600px"
    >
      <div v-if="loadingEffective" style="padding: 12px 0; opacity: 0.7">Loading...</div>
      <NSpace v-else-if="effectiveData" vertical :size="14">
        <div>
          <div style="font-weight: 600; margin-bottom: 6px">
            Total Effective ({{ effectiveData.effective_permissions.length }})
            <BpBadge v-if="effectiveData.is_superuser" tone="warn" symbol="▲" style="margin-left: 8px">
              superuser
            </BpBadge>
          </div>
          <NSpace v-if="effectiveData.effective_permissions.length" :size="6" wrap>
            <BpBadge
              v-for="code in effectiveData.effective_permissions"
              :key="`eff-${code}`"
              tone="ok"
              symbol="●"
            >
              {{ code }}
            </BpBadge>
          </NSpace>
          <div v-else style="opacity: 0.65">None</div>
        </div>
        <div>
          <div style="font-weight: 600; margin-bottom: 6px">
            From Roles ({{ effectiveData.role_permissions.length }})
          </div>
          <NSpace v-if="effectiveData.role_permissions.length" :size="6" wrap>
            <BpBadge
              v-for="code in effectiveData.role_permissions"
              :key="`role-${code}`"
              tone="info"
              symbol="■"
            >
              {{ code }}
            </BpBadge>
          </NSpace>
          <div v-else style="opacity: 0.65">None</div>
        </div>
        <div>
          <div style="font-weight: 600; margin-bottom: 6px">
            Direct Grants ({{ effectiveData.direct_permissions.length }})
          </div>
          <NSpace v-if="effectiveData.direct_permissions.length" :size="6" wrap>
            <BpBadge
              v-for="code in effectiveData.direct_permissions"
              :key="`dir-${code}`"
              tone="neutral"
              symbol="◆"
            >
              {{ code }}
            </BpBadge>
          </NSpace>
          <div v-else style="opacity: 0.65">None</div>
        </div>
      </NSpace>
    </NModal>
  </NCard>
</template>
