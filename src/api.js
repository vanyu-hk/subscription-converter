/**
 * Client for the self-hosted universal subscription backend API.
 * Automatically detects when served by server/app.py on the same origin.
 */

export async function probeServer() {
  try {
    const res = await fetch('./api/info', {
      method: 'GET',
      credentials: 'omit',
      cache: 'no-store',
      redirect: 'error',
      referrerPolicy: 'no-referrer',
    });
    if (!res.ok) return { hosted: false };
    const data = await res.json();
    return { hosted: Boolean(data && data.hosted), ...data };
  } catch {
    return { hosted: false };
  }
}

export class ServerClient {
  constructor(token = '') {
    this.token = token;
  }

  setToken(token) {
    this.token = String(token || '').trim();
  }

  isAuthenticated() {
    return Boolean(this.token);
  }

  async request(path, { method = 'GET', body } = {}) {
    if (!this.token) {
      throw new Error('请先输入管理员令牌连接服务端');
    }
    const headers = {
      Authorization: `Bearer ${this.token}`,
    };
    const init = {
      method,
      headers,
      credentials: 'omit',
      cache: 'no-store',
      redirect: 'error',
      referrerPolicy: 'no-referrer',
    };
    if (body !== undefined) {
      headers['Content-Type'] = 'application/json';
      init.body = JSON.stringify(body);
    }
    const res = await fetch(path, init);
    let payload = null;
    try {
      payload = await res.json();
    } catch {
      payload = null;
    }
    if (!res.ok) {
      const msg = payload && payload.error ? payload.error : `请求失败 (HTTP ${res.status})`;
      throw new Error(msg);
    }
    return payload;
  }

  listProfiles() {
    return this.request('./api/profiles');
  }

  getProfile(id) {
    return this.request(`./api/profiles/${id}`);
  }

  createProfile(payload) {
    return this.request('./api/profiles', { method: 'POST', body: payload });
  }

  async createPublicProfile(payload) {
    const res = await fetch('./api/public/profiles', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload), credentials: 'omit', cache: 'no-store',
      redirect: 'error', referrerPolicy: 'no-referrer',
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || `请求失败 (HTTP ${res.status})`);
    return data;
  }

  updateProfile(id, payload) {
    return this.request(`./api/profiles/${id}`, { method: 'PUT', body: payload });
  }

  refreshProfile(id) {
    return this.request(`./api/profiles/${id}/refresh`, { method: 'POST' });
  }

  rotateProfile(id) {
    return this.request(`./api/profiles/${id}/rotate`, { method: 'POST' });
  }

  deleteProfile(id) {
    return this.request(`./api/profiles/${id}`, { method: 'DELETE' });
  }

  convertOnServer(payload) {
    return this.request('./api/convert', { method: 'POST', body: payload });
  }
}

export function buildClientImportUrl(targetId, subUrl, name = 'Vanyu') {
  const encodedUrl = encodeURIComponent(subUrl);
  const encodedName = encodeURIComponent(name || 'Vanyu');
  switch (targetId) {
    case 'clash':
      return `clash://install-config?url=${encodedUrl}&name=${encodedName}`;
    case 'singbox':
      return `sing-box://import-remote-profile?url=${encodedUrl}#${encodedName}`;
    case 'surge':
      return `surge:///install-config?url=${encodedUrl}`;
    case 'loon':
      return `loon://import?sub=${encodedUrl}`;
    case 'shadowrocket':
      return `shadowrocket://config/add/${encodedUrl}`;
    default:
      return null;
  }
}
