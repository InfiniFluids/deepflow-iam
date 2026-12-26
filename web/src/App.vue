<script setup lang="ts">
import { computed, onMounted, reactive, ref, watch } from "vue";
import { BpAlert, BpBadge } from "@deepflow/blueprint/vue";
import { BpProvider } from "@deepflow/blueprint/vue";
import {
  NButton,
  NCard,
  NForm,
  NFormItem,
  NInput,
  NLayout,
  NLayoutContent,
  NLayoutHeader,
  NLayoutSider,
  NMenu,
  NMessageProvider,
  NModal,
  NSpace,
  NText,
  type MenuOption,
} from "naive-ui";
import {
  changePassword,
  fetchMe,
  getStoredRefreshToken,
  getStoredToken,
  login,
  logout,
  setStoredToken,
  type UserView,
} from "./api/client";
import AuditLogsPanel from "./components/AuditLogsPanel.vue";
import CatalogPanel from "./components/CatalogPanel.vue";
import RolesPanel from "./components/RolesPanel.vue";
import UsersPanel from "./components/UsersPanel.vue";

type SectionKey = "users" | "roles" | "catalog" | "audit";

const sections: Array<{ key: SectionKey; label: string; subtitle: string }> = [
  { key: "users", label: "Users & Grants", subtitle: "Accounts, role bindings, and resource scopes" },
  { key: "roles", label: "Roles & Permissions", subtitle: "RBAC role definitions and service actions" },
  { key: "catalog", label: "Resource Catalog", subtitle: "Synced resources from deepflow-turbine" },
  { key: "audit", label: "Audit Logs", subtitle: "Sign-in events and administrative changes" },
];

const menuOptions: MenuOption[] = sections.map((s) => ({ label: s.label, key: s.key }));

const isDark = ref(false);
const logoSrc = computed(() =>
  isDark.value ? "/logos/deepflow-iam-dark-square.svg" : "/logos/deepflow-iam-light-square.svg",
);
watch(
  isDark,
  (dark) => {
    document.documentElement.dataset.theme = dark ? "dark" : "light";
  },
  { immediate: true },
);
const activeKey = ref<SectionKey>("users");
const activeSection = computed(() => sections.find((s) => s.key === activeKey.value) ?? sections[0]);

const currentUser = ref<UserView | null>(null);
const loginLoading = ref(false);
const loginError = ref("");
const loginForm = reactive({ username: "admin", password: "" });

const showPwdModal = ref(false);
const pwdSubmitting = ref(false);
const pwdError = ref("");
const pwdForm = reactive({ current_password: "", new_password: "" });

async function restoreSession(): Promise<void> {
  if (!getStoredToken()) return;
  try {
    const me = await fetchMe();
    currentUser.value = me.user;
  } catch {
    setStoredToken(null);
    currentUser.value = null;
  }
}

async function handleLogin(): Promise<void> {
  loginLoading.value = true;
  loginError.value = "";
  try {
    const res = await login(loginForm.username.trim(), loginForm.password);
    setStoredToken(res.access_token, res.refresh_token);
    currentUser.value = res.user;
  } catch (err) {
    loginError.value = err instanceof Error ? err.message : "Sign in failed";
  } finally {
    loginLoading.value = false;
  }
}

async function handleLogout(): Promise<void> {
  const rt = getStoredRefreshToken();
  if (rt) {
    try {
      await logout(rt);
    } catch {
      // ignore network error on logout
    }
  }
  setStoredToken(null, null);
  currentUser.value = null;
}

async function handleChangePassword(): Promise<void> {
  pwdSubmitting.value = true;
  pwdError.value = "";
  try {
    await changePassword({
      current_password: pwdForm.current_password,
      new_password: pwdForm.new_password,
    });
    showPwdModal.value = false;
    pwdForm.current_password = "";
    pwdForm.new_password = "";
    setStoredToken(null, null);
    currentUser.value = null;
  } catch (err) {
    pwdError.value = err instanceof Error ? err.message : "Could not update password";
  } finally {
    pwdSubmitting.value = false;
  }
}

onMounted(() => {
  void restoreSession();
});
</script>

<template>
  <BpProvider>
    <NMessageProvider>
      <div
        v-if="!currentUser"
        style="min-height: 100dvh; display: flex; align-items: center; justify-content: center; padding: 24px"
      >
        <NCard style="max-width: 380px; width: 100%">
          <template #header>
            <div style="display: flex; align-items: center; gap: 10px">
              <img :src="logoSrc" alt="deepflow-iam logo" style="width: 32px; height: 32px; flex-shrink: 0" />
              <span style="font-family: var(--font-display); font-weight: 600; font-size: 18px">
                deepflow-iam
              </span>
            </div>
          </template>
          <NForm label-placement="top" @submit.prevent="handleLogin">
            <NFormItem label="Username">
              <NInput v-model:value="loginForm.username" placeholder="admin" />
            </NFormItem>
            <NFormItem label="Password">
              <NInput
                v-model:value="loginForm.password"
                type="password"
                show-password-on="click"
                @keyup.enter="handleLogin"
              />
            </NFormItem>
            <BpAlert v-if="loginError" type="error" :bordered="false" style="margin-bottom: 12px">
              {{ loginError }}
            </BpAlert>
            <NButton type="primary" block :loading="loginLoading" @click="handleLogin">
              Sign In
            </NButton>
          </NForm>
        </NCard>
      </div>

      <NLayout v-else has-sider style="height: 100dvh">
        <NLayoutSider bordered :width="230">
          <div style="padding: 14px 16px; display: flex; align-items: center; gap: 10px">
            <img :src="logoSrc" alt="deepflow-iam logo" style="width: 28px; height: 28px; flex-shrink: 0" />
            <span style="font-family: var(--font-display); font-weight: 600; font-size: 16px">
              deepflow-iam
            </span>
          </div>
          <NMenu v-model:value="activeKey" :options="menuOptions" />
        </NLayoutSider>

        <NLayout :native-scrollbar="false">
          <NLayoutHeader
            bordered
            style="padding: 12px 24px; display: flex; align-items: center; justify-content: space-between"
          >
            <div>
              <div style="font-weight: 600; font-size: 16px">{{ activeSection.label }}</div>
              <NText depth="3" style="font-size: 12px">{{ activeSection.subtitle }}</NText>
            </div>
            <NSpace align="center" :size="10">
              <BpBadge tone="info" symbol="●">{{ currentUser.username }}</BpBadge>
              <NButton size="small" secondary @click="showPwdModal = true">Password</NButton>
              <NButton size="small" quaternary @click="isDark = !isDark">
                {{ isDark ? "Light" : "Dark" }}
              </NButton>
              <NButton size="small" secondary @click="handleLogout">Sign Out</NButton>
            </NSpace>
          </NLayoutHeader>

          <NLayoutContent style="padding: 20px 24px">
            <UsersPanel v-if="activeKey === 'users'" />
            <RolesPanel v-else-if="activeKey === 'roles'" />
            <CatalogPanel v-else-if="activeKey === 'catalog'" />
            <AuditLogsPanel v-else />
          </NLayoutContent>
        </NLayout>
      </NLayout>

      <NModal v-model:show="showPwdModal" preset="card" title="Change Password" style="max-width: 400px">
        <NForm label-placement="top">
          <NFormItem label="Current Password">
            <NInput v-model:value="pwdForm.current_password" type="password" show-password-on="click" />
          </NFormItem>
          <NFormItem label="New Password (min 6 characters)">
            <NInput v-model:value="pwdForm.new_password" type="password" show-password-on="click" />
          </NFormItem>
          <BpAlert v-if="pwdError" type="error" :bordered="false" style="margin-bottom: 12px">
            {{ pwdError }}
          </BpAlert>
          <NSpace justify="end">
            <NButton @click="showPwdModal = false">Cancel</NButton>
            <NButton type="primary" :loading="pwdSubmitting" @click="handleChangePassword">
              Update Password
            </NButton>
          </NSpace>
        </NForm>
      </NModal>
    </NMessageProvider>
  </BpProvider>
</template>
