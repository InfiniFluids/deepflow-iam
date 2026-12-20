<script setup lang="ts">
import { h, onMounted, reactive, ref } from "vue";
import {
  BpBadge,
  BpDataTable,
  BpEmptyState,
  BpInput,
  BpToolbar,
} from "@deepflow/blueprint/vue";
import {
  NButton,
  NCard,
  NSpace,
  useMessage,
  type DataTableColumns,
} from "naive-ui";
import { fetchAuditLogs, type AuditLogView } from "../api/client";

const message = useMessage();
const loading = ref(false);
const rows = ref<AuditLogView[]>([]);
const actionFilter = ref("");
const actorFilter = ref("");

const pagination = reactive({
  page: 1,
  pageSize: 20,
  itemCount: 0,
});

async function loadLogs(): Promise<void> {
  loading.value = true;
  try {
    const res = await fetchAuditLogs(
      pagination.page,
      pagination.pageSize,
      actionFilter.value.trim() || undefined,
      actorFilter.value.trim() || undefined,
    );
    rows.value = res.data;
    pagination.itemCount = res.total;
  } catch (err) {
    message.error(err instanceof Error ? err.message : "Could not load audit logs.");
  } finally {
    loading.value = false;
  }
}

const columns: DataTableColumns<AuditLogView> = [
  {
    title: "Time",
    key: "created_at",
    width: 185,
    render: (r) => new Date(r.created_at).toLocaleString(),
  },
  {
    title: "Actor",
    key: "actor_username",
    width: 130,
    render: (r) => h("span", { style: "font-family: monospace" }, r.actor_username),
  },
  {
    title: "Action",
    key: "action",
    width: 190,
    render: (r) =>
      h(
        BpBadge,
        {
          tone: r.action.includes("failed") ? "err" : "ok",
          symbol: r.action.includes("failed") ? "✕" : "●",
        },
        () => r.action,
      ),
  },
  {
    title: "Target",
    key: "target_id",
    width: 220,
    render: (r) => h("span", { style: "font-family: monospace" }, `${r.target_type}:${r.target_id}`),
  },
  {
    title: "Detail",
    key: "detail",
    ellipsis: { tooltip: true },
    render: (r) => JSON.stringify(r.detail),
  },
];

onMounted(() => {
  void loadLogs();
});
</script>

<template>
  <NCard size="small">
    <NSpace vertical :size="12">
      <BpToolbar>
        <NSpace :size="8" align="center" wrap>
          <BpInput
            v-model:value="actionFilter"
            clearable
            size="small"
            placeholder="Filter action (e.g. auth.login)"
            style="width: 220px"
            @keyup.enter="() => { pagination.page = 1; loadLogs(); }"
            @clear="() => { pagination.page = 1; loadLogs(); }"
          />
          <BpInput
            v-model:value="actorFilter"
            clearable
            size="small"
            placeholder="Filter actor username"
            style="width: 190px"
            @keyup.enter="() => { pagination.page = 1; loadLogs(); }"
            @clear="() => { pagination.page = 1; loadLogs(); }"
          />
        </NSpace>
        <NButton size="small" secondary @click="loadLogs">Refresh</NButton>
      </BpToolbar>

      <BpEmptyState
        v-if="!loading && rows.length === 0"
        title="No audit events found"
        description="Try clearing the action or actor filter."
      />
      <BpDataTable
        v-else
        remote
        :loading="loading"
        :columns="columns"
        :data="rows"
        :pagination="pagination"
        :row-key="(row: AuditLogView) => row.id"
        @update:page="(p: number) => { pagination.page = p; loadLogs(); }"
      />
    </NSpace>
  </NCard>
</template>
