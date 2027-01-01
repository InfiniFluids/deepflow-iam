/**
 * Canonical Auth v2 Vue 3 composable for DeepFlow SPAs behind same-origin Caddy/Gateway.
 * Zero JWTs in localStorage; authenticates via HttpOnly SameSite=Strict cookies on deepflow-iam.
 */
import { onMounted, onUnmounted, ref, shallowRef } from 'vue'

export interface DeepFlowIamUser {
  id: string
  username: string
  full_name: string
  is_active: boolean
  is_superuser: boolean
  roles: string[]
}

export interface DeepFlowSession {
  user: DeepFlowIamUser
  permissions: string[]
}

export function useDeepFlowSession(authBasePath = '/api/iam/api/v1/auth') {
  const session = shallowRef<DeepFlowSession | null>(null)
  const busy = ref(false)
  const state = ref<'loading' | 'ready' | 'login' | 'unavailable'>('loading')
  const error = ref('')

  function can(capability: string, allowSuperuser = true): boolean {
    const s = session.value
    if (!s) return false
    if (allowSuperuser && s.user.is_superuser) return true
    return s.permissions.includes(capability)
  }

  async function refreshSession() {
    if (busy.value) return
    busy.value = true
    error.value = ''
    try {
      const resp = await fetch(`${authBasePath}/session`, {
        method: 'GET',
        credentials: 'same-origin',
        cache: 'no-store',
        signal: AbortSignal.timeout(12000),
      })
      if (resp.ok) {
        session.value = (await resp.json()) as DeepFlowSession
        state.value = 'ready'
        return
      }
      session.value = null
      if (resp.status === 401 || resp.status === 403) {
        state.value = 'login'
        return
      }
      throw new Error('Identity service unavailable')
    } catch {
      session.value = null
      state.value = 'unavailable'
      error.value = 'Chưa kết nối được dịch vụ xác thực DeepFlow IAM.'
    } finally {
      busy.value = false
    }
  }

  async function login(username: string, password: string): Promise<boolean> {
    if (busy.value) return false
    busy.value = true
    error.value = ''
    try {
      const resp = await fetch(`${authBasePath}/cookie-login`, {
        method: 'POST',
        credentials: 'same-origin',
        cache: 'no-store',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: username.trim(), password }),
        signal: AbortSignal.timeout(12000),
      })
      if (resp.ok) {
        session.value = (await resp.json()) as DeepFlowSession
        state.value = 'ready'
        return true
      }
      session.value = null
      if (resp.status === 401) error.value = 'Tên đăng nhập hoặc mật khẩu không đúng.'
      else if (resp.status === 403) error.value = 'Tài khoản bị khóa hoặc chưa được cấp quyền.'
      else if (resp.status === 429) error.value = 'Thử đăng nhập quá nhiều lần. Vui lòng thử lại sau.'
      else error.value = 'Dịch vụ xác thực tạm thời không khả dụng.'
      state.value = 'login'
      return false
    } catch {
      session.value = null
      state.value = 'unavailable'
      error.value = 'Chưa kết nối được dịch vụ xác thực DeepFlow IAM.'
      return false
    } finally {
      busy.value = false
    }
  }

  async function logout(): Promise<void> {
    if (busy.value) return
    busy.value = true
    try {
      await fetch(`${authBasePath}/cookie-logout`, {
        method: 'POST',
        credentials: 'same-origin',
        cache: 'no-store',
        signal: AbortSignal.timeout(12000),
      })
    } finally {
      session.value = null
      state.value = 'login'
      error.value = ''
      busy.value = false
    }
  }

  function onFocus() {
    if (session.value) void refreshSession()
  }

  let timer: ReturnType<typeof setInterval> | undefined
  onMounted(() => {
    void refreshSession()
    window.addEventListener('focus', onFocus)
    timer = setInterval(onFocus, 60_000)
  })
  onUnmounted(() => {
    window.removeEventListener('focus', onFocus)
    clearInterval(timer)
  })

  return { session, busy, state, error, can, refreshSession, login, logout }
}
