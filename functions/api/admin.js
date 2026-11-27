/* 2026-11-27 rev.2 — functions/api/admin.js (회원 목록 요청 추가: GET /api/admin?type=members · admin.html rev.2와 짝)
 * 2026-11-27 rev.1 — 관리자 API 처음 만듦 (admin.html rev.1과 짝)
 *
 * 하는 일: 관리자 로그인 · 신청자 목록 · 수정 · 삭제
 * 주소: /api/admin   (Cloudflare Pages가 functions 폴더를 보고 자동으로 만들어 줌)
 * 필요:
 *   - D1 바인딩 이름 "DB" (env.DB)
 *   - Secret "ADMIN_PASSWORD" (env.ADMIN_PASSWORD) — 비밀번호는 코드에 넣지 않음
 *
 * 요청 방법:
 *   POST   /api/admin  { password }                  → 로그인, 입장권(token) 발급
 *   GET    /api/admin                                → 신청자 목록 + 총 인원 (입장권 필요)
 *   GET    /api/admin?type=members                   → 회원 목록 + 총 회원 수 (입장권 필요 · rev.2)
 *   PUT    /api/admin  { id, name, company, position, phone, email } → 수정 (입장권 필요)
 *   DELETE /api/admin  { id }                        → 삭제                (입장권 필요)
 *   입장권은 요청 머리글 "Authorization: Bearer <token>" 으로 보냄
 *
 * 입장권: "만료시각.서명" 모양. 서명은 ADMIN_PASSWORD를 열쇠로 만든 HMAC이라 위조 불가.
 *         12시간 뒤 만료 · 비밀번호를 바꾸면 기존 입장권은 모두 무효.
 */

const TOKEN_LIFETIME_MS = 12 * 60 * 60 * 1000; // 입장권 유효 시간 12시간
const WRONG_PASSWORD_DELAY_MS = 1000;          // 비밀번호가 틀리면 1초 늦게 답함
const MAX_BODY_BYTES = 4096;
const LIST_LIMIT = 1000;                        // 목록 최대 줄 수 (특강 정원보다 훨씬 큼)
const MAX_LENGTH = { name: 50, phone: 20, email: 254, company: 100, position: 50 };
const EMAIL_RULE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

const textEncoder = new TextEncoder();

// ===== 공통 도우미 =====

function jsonResponse(status, body) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      'X-Robots-Tag': 'noindex',
    },
  });
}

function wait(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

// 바이트 배열 ↔ 주소에 넣기 안전한 글자(base64url)
function toBase64Url(bytes) {
  let text = '';
  for (const byte of bytes) text += String.fromCharCode(byte);
  return btoa(text).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

// 길이가 같은 두 글자를 걸리는 시간 차이 없이 비교 (비밀번호 추측 방지)
function safeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

async function sha256Text(text) {
  const digest = await crypto.subtle.digest('SHA-256', textEncoder.encode(text));
  return toBase64Url(new Uint8Array(digest));
}

async function signText(secret, text) {
  const key = await crypto.subtle.importKey(
    'raw', textEncoder.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']
  );
  const signature = await crypto.subtle.sign('HMAC', key, textEncoder.encode(text));
  return toBase64Url(new Uint8Array(signature));
}

// ===== 입장권 =====

async function createToken(secret) {
  const expiresAt = Date.now() + TOKEN_LIFETIME_MS;
  const signature = await signText(secret, 'admin:' + expiresAt);
  return expiresAt + '.' + signature;
}

async function isValidToken(secret, token) {
  if (typeof token !== 'string') return false;
  const parts = token.split('.');
  if (parts.length !== 2 || !/^\d{10,16}$/.test(parts[0])) return false;
  const expiresAt = Number(parts[0]);
  const now = Date.now();
  if (expiresAt < now || expiresAt > now + TOKEN_LIFETIME_MS + 60000) return false;
  const expected = await signText(secret, 'admin:' + expiresAt);
  return safeEqual(parts[1], expected);
}

function readBearerToken(request) {
  const header = request.headers.get('Authorization') || '';
  return header.startsWith('Bearer ') ? header.slice(7).trim() : '';
}

// ===== 입력값 =====

async function readJsonBody(request) {
  const raw = await request.text();
  if (raw.length > MAX_BODY_BYTES) return null;
  try {
    const body = JSON.parse(raw);
    return body && typeof body === 'object' ? body : null;
  } catch {
    return null;
  }
}

function readText(value) {
  return typeof value === 'string' ? value.trim() : '';
}

function readId(value) {
  const id = Number(value);
  return Number.isInteger(id) && id > 0 ? id : null;
}

// 신청 팝업(apply.js)과 같은 규칙으로 검사 — 문제가 있으면 안내 문장, 없으면 null
function findInputProblem(data) {
  if (!data.name) return '이름을 입력해 주세요.';
  if (!data.phone) return '연락처를 입력해 주세요.';
  if (!data.email) return '이메일을 입력해 주세요.';
  for (const key of Object.keys(MAX_LENGTH)) {
    if (data[key].length > MAX_LENGTH[key]) return '입력한 내용이 너무 깁니다.';
  }
  const phoneDigits = data.phone.replace(/[^0-9]/g, '');
  if (!/^[0-9\-\s+()]+$/.test(data.phone) || phoneDigits.length < 9 || phoneDigits.length > 13) {
    return '연락처를 숫자로 정확히 입력해 주세요.';
  }
  if (!EMAIL_RULE.test(data.email)) return '이메일 형식을 확인해 주세요.';
  return null;
}

function toApplicant(row) {
  return {
    id: row.id,
    name: row.name,
    company: row.company || '',
    position: row.position || '',
    phone: row.phone,
    email: row.email,
    created_at: row.created_at,
  };
}

// ===== 각 기능 =====

async function handleLogin(request, secret) {
  const body = await readJsonBody(request);
  const password = body ? (typeof body.password === 'string' ? body.password : '') : '';

  // 해시로 바꿔 길이를 같게 만든 뒤 비교
  const [givenHash, realHash] = await Promise.all([sha256Text(password), sha256Text(secret)]);
  if (!password || !safeEqual(givenHash, realHash)) {
    await wait(WRONG_PASSWORD_DELAY_MS);
    return jsonResponse(401, { ok: false, error: 'wrong_password' });
  }
  return jsonResponse(200, { ok: true, token: await createToken(secret) });
}

async function handleList(env) {
  const [countResult, listResult] = await env.DB.batch([
    env.DB.prepare('SELECT COUNT(*) AS total FROM applicants'),
    env.DB.prepare(
      `SELECT id, name, company, position, phone, email, created_at
       FROM applicants ORDER BY id DESC LIMIT ?1`
    ).bind(LIST_LIMIT),
  ]);
  const total = (countResult.results && countResult.results[0] && countResult.results[0].total) || 0;
  const rows = (listResult.results || []).map(toApplicant);
  return jsonResponse(200, { ok: true, total, applicants: rows });
}

// rev.2: 회원 목록 — 화면에 필요한 칸만 보냄 (카카오 회원번호·이메일·입장권은 보내지 않음)
async function handleMemberList(env) {
  const [countResult, listResult] = await env.DB.batch([
    env.DB.prepare('SELECT COUNT(*) AS total FROM members'),
    env.DB.prepare(
      `SELECT id, provider, nickname, created_at, last_login_at
       FROM members ORDER BY id DESC LIMIT ?1`
    ).bind(LIST_LIMIT),
  ]);
  const total = (countResult.results && countResult.results[0] && countResult.results[0].total) || 0;
  const members = (listResult.results || []).map((row) => ({
    id: row.id,
    provider: row.provider,
    nickname: row.nickname || '',
    created_at: row.created_at,
    last_login_at: row.last_login_at || '',
  }));
  return jsonResponse(200, { ok: true, total, members });
}

async function handleUpdate(request, env) {
  const body = await readJsonBody(request);
  if (!body) return jsonResponse(400, { ok: false, message: '잘못된 요청입니다.' });
  const id = readId(body.id);
  if (!id) return jsonResponse(400, { ok: false, message: '잘못된 요청입니다.' });

  const data = {
    name: readText(body.name),
    company: readText(body.company),
    position: readText(body.position),
    phone: readText(body.phone),
    email: readText(body.email),
  };
  const problem = findInputProblem(data);
  if (problem) return jsonResponse(400, { ok: false, message: problem });

  try {
    const saved = await env.DB.prepare(
      `UPDATE applicants
       SET name = ?1, company = ?2, position = ?3, phone = ?4, email = ?5
       WHERE id = ?6
       RETURNING id, name, company, position, phone, email, created_at`
    )
      .bind(data.name, data.company || null, data.position || null, data.phone, data.email, id)
      .first();
    if (!saved) return jsonResponse(404, { ok: false, message: '이미 삭제된 신청자입니다.' });
    return jsonResponse(200, { ok: true, applicant: toApplicant(saved) });
  } catch (error) {
    const message = String((error && error.message) || error);
    if (message.includes('UNIQUE') && message.includes('email')) {
      return jsonResponse(409, { ok: false, message: '다른 신청자가 이미 쓰고 있는 이메일입니다.' });
    }
    console.error('신청자 수정 실패:', message);
    return jsonResponse(500, { ok: false });
  }
}

async function handleDelete(request, env) {
  const body = await readJsonBody(request);
  const id = body ? readId(body.id) : null;
  if (!id) return jsonResponse(400, { ok: false, message: '잘못된 요청입니다.' });

  const result = await env.DB.prepare('DELETE FROM applicants WHERE id = ?1').bind(id).run();
  const changes = (result && result.meta && result.meta.changes) || 0;
  if (!changes) return jsonResponse(404, { ok: false, message: '이미 삭제된 신청자입니다.' });
  return jsonResponse(200, { ok: true, id });
}

// ===== 입구: 모든 요청이 여기로 들어옴 =====

export async function onRequest({ request, env }) {
  // 다른 사이트에서 보낸 요청은 거절
  const origin = request.headers.get('Origin');
  if (origin && origin !== new URL(request.url).origin) {
    return jsonResponse(403, { ok: false });
  }

  const secret = typeof env.ADMIN_PASSWORD === 'string' ? env.ADMIN_PASSWORD : '';
  if (!secret) {
    console.error('Secret "ADMIN_PASSWORD"가 설정되지 않았습니다.');
    return jsonResponse(500, { ok: false, error: 'not_configured' });
  }
  if (!env.DB) {
    console.error('D1 바인딩 "DB"가 연결되지 않았습니다.');
    return jsonResponse(500, { ok: false, error: 'not_configured' });
  }

  const method = request.method;
  try {
    if (method === 'POST') return await handleLogin(request, secret);

    // 이 아래는 모두 입장권이 있어야 함
    if (!(await isValidToken(secret, readBearerToken(request)))) {
      return jsonResponse(401, { ok: false, error: 'unauthorized' });
    }
    if (method === 'GET') {
      const type = new URL(request.url).searchParams.get('type');
      return type === 'members' ? await handleMemberList(env) : await handleList(env);
    }
    if (method === 'PUT') return await handleUpdate(request, env);
    if (method === 'DELETE') return await handleDelete(request, env);
    return jsonResponse(405, { ok: false });
  } catch (error) {
    console.error('관리자 API 오류:', String((error && error.message) || error));
    return jsonResponse(500, { ok: false });
  }
}
