<script setup lang="ts">
import { computed, h, onMounted, reactive, ref } from "vue";
import {
  BpBadge,
  BpCheckbox,
  BpDataTable,
  BpEmptyState,
  BpInput,
  BpSelect,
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
  NTabPane,
  NTabs,
  useMessage,
  type DataTableColumns,
} from "naive-ui";
import {
  createPermission,
  createRole,
  fetchPermissions,
  fetchRoles,
  replaceRolePermissions,
  type PermissionView,
  type RoleView,
} from "../api/client";

const message = useMessage();
const loadingRoles = ref(false);
const loadingPerms = ref(false);
const roles = ref<RoleView[]>([]);
const permissions = ref<PermissionView[]>([]);
const allPermissions = ref<PermissionView[]>([]);
const serviceFilter = ref<string | null>(null);
const roleSearch = ref("");
const permSearch = ref("");

const rolesPagination = reactive({
  page: 1,
  pageSize: 20,
  itemCount: 0,
  showSizePicker: true,
  pageSizes: [20, 50, 100],
});

const permsPagination = reactive({
  page: 1,
  pageSize: 20,
  itemCount: 0,
  showSizePicker: true,
  pageSizes: [20, 50, 100],
});

const showRoleModal = ref(false);
const creatingRole = ref(false);
const roleForm = reactive({
  code: "",
  name: "",
  service: "global",
  description: "",
  permission_codes: [] as string[],
});

const showPermModal = ref(false);
const creatingPerm = ref(false);
const permForm = reactive({
  code: "",
  service: "turbine",
  description: "",
});

const showEditPermsModal = ref(false);
const savingPerms = ref(false);
const editingRole = ref<RoleView | null>(null);
const selectedPermCodes = ref<string[]>([]);

const permissionOptions = computed(() =>
  allPermissions.value.map((p) => ({ label: `${p.code} (${p.service})`, value: p.code })),
);

const serviceOptions = computed(() => {
  const set = new Set<string>(["global"]);
  for (const r of roles.value) {
    if (r.service) set.add(r.service);
  }
  for (const p of allPermissions.value) {
    if (p.service) set.add(p.service);
  }
  return Array.from(set)
    .sort()
    .map((s) => ({ label: s, value: s }));
});

async function loadRoles(): Promise<void> {
  loadingRoles.value = true;
  try {
    const rRes = await fetchRoles(
      rolesPagination.page,
      rolesPagination.pageSize,
      serviceFilter.value || undefined,
      roleSearch.value,
    );
    roles.value = rRes.data;
    rolesPagination.itemCount = rRes.total;
  } catch (err) {
    message.error(err instanceof Error ? err.message : "Could not load roles.");
  } finally {
    loadingRoles.value = false;
  }
}

async function loadPermissions(): Promise<void> {
  loadingPerms.value = true;
  try {
    const pRes = await fetchPermissions(
      permsPagination.page,
      permsPagination.pageSize,
      serviceFilter.value || undefined,
      permSearch.value,
    );
    permissions.value = pRes.data;
    permsPagination.itemCount = pRes.total;
  } catch (err) {
    message.error(err instanceof Error ? err.message : "Could not load permissions.");
  } finally {
    loadingPerms.value = false;
  }
}

async function loadPermissionChoices(): Promise<void> {
  const pRes = await fetchPermissions(1, 200);
  allPermissions.value = pRes.data;
}

async function loadAll(): Promise<void> {
  await Promise.all([loadRoles(), loadPermissions(), loadPermissionChoices()]);
}

function applyServiceFilter(): void {
  rolesPagination.page = 1;
  permsPagination.page = 1;
  void loadAll();
}

async function handleCreateRole(): Promise<void> {
  creatingRole.value = true;
  try {
    await createRole({
      code: roleForm.code.trim(),
      name: roleForm.name.trim(),
      service: roleForm.service.trim() || "global",
      description: roleForm.description.trim(),
      permission_codes: roleForm.permission_codes,
    });
    showRoleModal.value = false;
    roleForm.code = "";
    roleForm.name = "";
    roleForm.service = "global";
    roleForm.description = "";
    roleForm.permission_codes = [];
    message.success("Role created.");
    await loadAll();
  } catch (err) {
    message.error(err instanceof Error ? err.message : "Could not create role.");
  } finally {
    creatingRole.value = false;
  }
}

async function handleCreatePerm(): Promise<void> {
  creatingPerm.value = true;
  try {
    await createPermission({
      code: permForm.code.trim(),
      service: permForm.service.trim() || "turbine",
      description: permForm.description.trim(),
    });
    showPermModal.value = false;
    permForm.code = "";
    permForm.description = "";
    message.success("Permission created.");
    await loadAll();
  } catch (err) {
    message.error(err instanceof Error ? err.message : "Could not create permission.");
  } finally {
    creatingPerm.value = false;
  }
}

function openEditRolePermissions(row: RoleView): void {
  editingRole.value = row;
  selectedPermCodes.value = [...row.permissions];
  showEditPermsModal.value = true;
}

async function handleSaveRolePermissions(): Promise<void> {
  if (!editingRole.value) return;
  savingPerms.value = true;
  try {
    await replaceRolePermissions(editingRole.value.id, selectedPermCodes.value);
    showEditPermsModal.value = false;
    message.success(`Updated permissions for ${editingRole.value.code}.`);
    await loadAll();
  } catch (err) {
    message.error(err instanceof Error ? err.message : "Could not update role permissions.");
  } finally {
    savingPerms.value = false;
  }
}

const roleColumns: DataTableColumns<RoleView> = [
  {
    title: "Code",
    key: "code",
    width: 130,
    render: (r) => h("span", { style: "font-family: monospace" }, r.code),
  },
  { title: "Name", key: "name", width: 170 },
  {
    title: "Service",
    key: "service",
    width: 110,
    render: (r) => h(BpBadge, { tone: "neutral", symbol: "■" }, () => r.service || "global"),
  },
  {
    title: "Permissions",
    key: "permissions",
    render: (r) =>
      h(
        NSpace,
        { size: 4, wrap: true },
        () => r.permissions.map((code) => h(BpBadge, { tone: "info", symbol: "●" }, () => code)),
      ),
  },
  {
    title: "Action",
    key: "action",
    width: 140,
    render: (r) =>
      h(
        NButton,
        { size: "small", secondary: true, onClick: () => openEditRolePermissions(r) },
        () => "Permissions",
      ),
  },
];

const permColumns: DataTableColumns<PermissionView> = [
  {
    title: "Code",
    key: "code",
    width: 210,
    render: (r) => h("span", { style: "font-family: monospace" }, r.code),
  },
  {
    title: "Service",
    key: "service",
    width: 110,
    render: (r) => h(BpBadge, { tone: "neutral", symbol: "■" }, () => r.service),
  },
  { title: "Description", key: "description" },
];

onMounted(() => {
  void loadAll();
});
</script>

<template>
  <NCard size="small">
    <NTabs type="line" animated>
      <NTabPane name="roles" tab="Roles">
        <NSpace vertical :size="12">
          <BpToolbar>
            <NSpace :size="8" align="center" wrap>
              <BpInput
                v-model:value="roleSearch"
                clearable
                size="small"
                placeholder="Search role code or name"
                style="width: 210px"
                @keyup.enter="() => { rolesPagination.page = 1; loadRoles(); }"
                @clear="() => { rolesPagination.page = 1; loadRoles(); }"
              />
              <BpSelect
                v-model:value="serviceFilter"
                clearable
                size="small"
                placeholder="All services"
                :options="serviceOptions"
                style="width: 170px"
                @update:value="applyServiceFilter"
              />
              <NButton size="small" secondary @click="loadRoles">Refresh</NButton>
            </NSpace>
            <NButton size="small" type="primary" @click="showRoleModal = true">Create Role</NButton>
          </BpToolbar>
          <BpEmptyState
            v-if="!loadingRoles && roles.length === 0"
            title="No roles found"
            description="Adjust the search/service filter or create a new role."
          />
          <BpDataTable
            v-else
            remote
            :loading="loadingRoles"
            :columns="roleColumns"
            :data="roles"
            :pagination="rolesPagination"
            :row-key="(r: RoleView) => r.id"
            @update:page="(p: number) => { rolesPagination.page = p; loadRoles(); }"
            @update:page-size="(s: number) => { rolesPagination.pageSize = s; rolesPagination.page = 1; loadRoles(); }"
          />
        </NSpace>
      </NTabPane>

      <NTabPane name="permissions" tab="Permissions">
        <NSpace vertical :size="12">
          <BpToolbar>
            <NSpace :size="8" align="center" wrap>
              <BpInput
                v-model:value="permSearch"
                clearable
                size="small"
                placeholder="Search permission code"
                style="width: 210px"
                @keyup.enter="() => { permsPagination.page = 1; loadPermissions(); }"
                @clear="() => { permsPagination.page = 1; loadPermissions(); }"
              />
              <BpSelect
                v-model:value="serviceFilter"
                clearable
                size="small"
                placeholder="All services"
                :options="serviceOptions"
                style="width: 170px"
                @update:value="applyServiceFilter"
              />
              <NButton size="small" secondary @click="loadPermissions">Refresh</NButton>
            </NSpace>
            <NButton size="small" type="primary" @click="showPermModal = true">Add Permission</NButton>
          </BpToolbar>
          <BpEmptyState
            v-if="!loadingPerms && permissions.length === 0"
            title="No permissions found"
            description="Adjust the search/service filter or add a new permission."
          />
          <BpDataTable
            v-else
            remote
            :loading="loadingPerms"
            :columns="permColumns"
            :data="permissions"
            :pagination="permsPagination"
            :row-key="(p: PermissionView) => p.id"
            @update:page="(p: number) => { permsPagination.page = p; loadPermissions(); }"
            @update:page-size="(s: number) => { permsPagination.pageSize = s; permsPagination.page = 1; loadPermissions(); }"
          />
        </NSpace>
      </NTabPane>
    </NTabs>

    <NModal v-model:show="showRoleModal" preset="card" title="Create Role" style="max-width: 480px">
      <NForm label-placement="top">
        <NFormItem label="Code">
          <BpInput v-model:value="roleForm.code" placeholder="dispatcher" />
        </NFormItem>
        <NFormItem label="Name">
          <BpInput v-model:value="roleForm.name" placeholder="Task Dispatcher" />
        </NFormItem>
        <NFormItem label="Service / App">
          <BpInput v-model:value="roleForm.service" placeholder="global / tide_control / turbine" />
        </NFormItem>
        <NFormItem label="Description">
          <BpInput v-model:value="roleForm.description" />
        </NFormItem>
        <NFormItem label="Permissions">
          <BpSelect v-model:value="roleForm.permission_codes" multiple :options="permissionOptions" />
        </NFormItem>
        <NSpace justify="end">
          <NButton @click="showRoleModal = false">Cancel</NButton>
          <NButton type="primary" :loading="creatingRole" @click="handleCreateRole">Create</NButton>
        </NSpace>
      </NForm>
    </NModal>

    <NModal v-model:show="showPermModal" preset="card" title="Add Permission" style="max-width: 460px">
      <NForm label-placement="top">
        <NFormItem label="Code">
          <BpInput v-model:value="permForm.code" placeholder="traffic:read" />
        </NFormItem>
        <NFormItem label="Service">
          <BpInput v-model:value="permForm.service" placeholder="turbine" />
        </NFormItem>
        <NFormItem label="Description">
          <BpInput v-model:value="permForm.description" />
        </NFormItem>
        <NSpace justify="end">
          <NButton @click="showPermModal = false">Cancel</NButton>
          <NButton type="primary" :loading="creatingPerm" @click="handleCreatePerm">Save</NButton>
        </NSpace>
      </NForm>
    </NModal>

    <NModal
      v-model:show="showEditPermsModal"
      preset="card"
      :title="`Permissions: ${editingRole?.code || ''}`"
      style="max-width: 520px"
    >
      <NSpace vertical :size="16">
        <div style="max-height: 360px; overflow-y: auto">
          <NCheckboxGroup v-model:value="selectedPermCodes">
            <NSpace vertical :size="8">
              <BpCheckbox v-for="opt in permissionOptions" :key="opt.value" :value="opt.value">
                {{ opt.label }}
              </BpCheckbox>
            </NSpace>
          </NCheckboxGroup>
        </div>
        <NSpace justify="end">
          <NButton @click="showEditPermsModal = false">Cancel</NButton>
          <NButton type="primary" :loading="savingPerms" @click="handleSaveRolePermissions">
            Save Permissions
          </NButton>
        </NSpace>
      </NSpace>
    </NModal>
  </NCard>
</template>
