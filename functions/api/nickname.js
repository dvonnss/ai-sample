/* 2026-11-27 rev.1 — functions/api/nickname.js (처음 가입할 때 닉네임 저장 · 처음 만듦)
 *
 * 하는 일: nickname.html에서 보낸 닉네임을 저장한다. 처음 가입할 때 한 번만.
 * 주소: POST /api/nickname   { nickname }
 * 필요: D1 바인딩 "DB"
 *
 * 저장 조건: 쿠키의 일회용 입장권(signup_token)이 DB의 지문과 같고, 만든 지 10분이 안 됐고,
 *            아직 닉네임이 없는 회원일 때만. 저장되면 입장권은 DB와 쿠키에서 모두 지움.
 * 닉네임 규칙: 2~12자, 한글·영문·숫자만 (다른 회원과 중복 불가 · 영문 대소문자는 같은 것으로 봄)
 *
 * 돌려주는 답:
 *   200 { ok: true, nickname }          저장 성공
 *   400 { ok: false, message }          닉네임 규칙 위반 / 잘못된 요청
 *   401 { ok: false, error: "expired" } 입장권 없음·틀림·10분 지남
 *   403 { ok: false }                   다른 사이트에서 보낸 요청
 *   409 { ok: false, message }          이미 사용 중인 닉네임
 */

const TOKEN_COOKIE = 'signup_token';
const NICKNAME_RULE = /^[가-힣a-zA-Z0-9]{2,12}$/;
const MAX_BODY_BYTES = 1024;

const textEncoder = new TextEncoder();

function jsonResponse(status, body, cookies) {
  const headers = new Headers({ 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
  for (const cookie of cookies || []) headers.append('Set-Cookie', cookie);
  return new Response(JSON.stringify(body), { status, headers });
}

function toBase64Url(bytes) {
  let text = '';
  for (const byte of bytes) text += String.fromCharCode(byte);
  return btoa(text).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

async function sha256Text(text) {
  const digest = await crypto.subtle.digest('SHA-256', textEncoder.encode(text));
  return toBase64Url(new Uint8Array(digest));
}

function readCookie(request, name) {
  const header = request.headers.get('Cookie') || '';
  for (const part of header.split(';')) {
    const eq = part.indexOf('=');
    if (eq > -1 && part.slice(0, eq).trim() === name) return part.slice(eq + 1).trim();
  }
  return '';
}

const CLEAR_TOKEN_COOKIE = `${TOKEN_COOKIE}=; Max-Age=0; Path=/api/nickname; HttpOnly; Secure; SameSite=Lax`;

export async function onRequestPost({ request, env }) {
  // 1) 다른 사이트에서 보낸 요청은 거절
  const origin = request.headers.get('Origin');
  if (origin && origin !== new URL(request.url).origin) return jsonResponse(403, { ok: false });

  if (!env.DB) {
    console.error('D1 바인딩 "DB"가 연결되지 않았습니다.');
    return jsonResponse(500, { ok: false });
  }

  // 2) 입장권 확인 (쿠키에 없으면 바로 거절)
  const token = readCookie(request, TOKEN_COOKIE);
  if (!token || token.length > 100) return jsonResponse(401, { ok: false, error: 'expired' });

  // 3) 닉네임 읽기 · 규칙 검사
  let nickname = '';
  try {
    const raw = await request.text();
    if (raw.length > MAX_BODY_BYTES) return jsonResponse(400, { ok: false, message: '잘못된 요청입니다.' });
    const body = JSON.parse(raw);
    nickname = body && typeof body.nickname === 'string' ? body.nickname.trim() : '';
  } catch {
    return jsonResponse(400, { ok: false, message: '잘못된 요청입니다.' });
  }
  if (!nickname) return jsonResponse(400, { ok: false, message: '닉네임을 입력해 주세요.' });
  if (!NICKNAME_RULE.test(nickname)) {
    return jsonResponse(400, { ok: false, message: '닉네임은 2~12자, 한글·영문·숫자만 쓸 수 있습니다.' });
  }

  // 4) 저장 — 입장권 지문이 맞고 10분 안이고 닉네임이 아직 없을 때만 (한 번에 처리해서 두 번 저장 불가)
  try {
    const tokenHash = await sha256Text(token);
    const saved = await env.DB.prepare(
      `UPDATE members
       SET nickname = ?1,
           signup_token = NULL,
           signup_token_created_at = NULL,
           last_login_at = datetime('now', '+9 hours')
       WHERE signup_token = ?2
         AND signup_token_created_at >= datetime('now', '+9 hours', '-10 minutes')
         AND nickname IS NULL
       RETURNING nickname`
    )
      .bind(nickname, tokenHash)
      .first();

    if (!saved) return jsonResponse(401, { ok: false, error: 'expired' }, [CLEAR_TOKEN_COOKIE]);
    return jsonResponse(200, { ok: true, nickname: saved.nickname }, [CLEAR_TOKEN_COOKIE]);
  } catch (error) {
    const message = String((error && error.message) || error);
    if (message.includes('UNIQUE') && message.includes('nickname')) {
      return jsonResponse(409, { ok: false, message: '이미 사용 중인 닉네임입니다' });
    }
    console.error('닉네임 저장 실패:', message);
    return jsonResponse(500, { ok: false });
  }
}
