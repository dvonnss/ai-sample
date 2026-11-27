/* 2026-11-27 rev.1 — functions/api/kakao/callback.js (카카오 확인 후 돌아온 손님 받기 · 처음 만듦)
 *
 * 하는 일: 카카오 본인 확인이 끝나고 돌아오면 members 표를 보고 다음 화면을 정한다.
 * 주소: GET /api/kakao/callback   (카카오 개발자 사이트에 "돌아올 주소"로 등록)
 * 필요: D1 바인딩 "DB" · Secret "KAKAO_REST_API_KEY", "KAKAO_CLIENT_SECRET"
 *
 *  상황                     | 가입으로 왔을 때                     | 로그인으로 왔을 때
 *  처음 온 사람             | 닉네임 없이 저장 → nickname.html    | signup.html (먼저 가입해 주세요)
 *  가입했지만 닉네임 없음    | nickname.html                       | nickname.html
 *  가입 완료한 회원         | login.html (이미 가입된 회원) → 홈   | 최근 로그인 날짜 갱신 → 홈
 *
 * 쿠키:
 *  - signup_token   : 닉네임 입력용 일회용 입장권 (10분 · 화면 스크립트는 못 읽음)
 *  - login_nickname : 홈 메뉴에 닉네임을 알려 주는 쪽지 (1분 · 홈이 읽고 바로 지움)
 *  - DB에는 입장권 원본이 아니라 지문(SHA-256)만 저장 → DB가 새어도 입장권을 쓸 수 없음
 */

const REDIRECT_URI = 'https://ai-sample-c2w.pages.dev/api/kakao/callback';
const PROVIDER = 'kakao';
const STATE_COOKIE = 'kakao_state';
const TOKEN_COOKIE = 'signup_token';
const NICKNAME_COOKIE = 'login_nickname';
const TOKEN_MAX_AGE_SECONDS = 600; // 입장권 10분
const NICKNAME_MAX_AGE_SECONDS = 60; // 닉네임 쪽지 1분

const textEncoder = new TextEncoder();

// ===== 도우미 =====

function toBase64Url(bytes) {
  let text = '';
  for (const byte of bytes) text += String.fromCharCode(byte);
  return btoa(text).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function makeRandomText(byteLength) {
  return toBase64Url(crypto.getRandomValues(new Uint8Array(byteLength)));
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

function safeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

// 다른 화면으로 보내기 (쿠키 여러 개를 함께 붙일 수 있음)
function redirectTo(origin, path, cookies) {
  const headers = new Headers({ Location: new URL(path, origin).toString(), 'Cache-Control': 'no-store' });
  // state 쿠키는 한 번 쓰면 항상 지움
  headers.append('Set-Cookie', `${STATE_COOKIE}=; Max-Age=0; Path=/api/kakao; HttpOnly; Secure; SameSite=Lax`);
  for (const cookie of cookies || []) headers.append('Set-Cookie', cookie);
  return new Response(null, { status: 302, headers });
}

// ===== 카카오와 대화 =====

// 받은 code를 카카오 출입증(access token)으로 바꿈
async function fetchKakaoAccessToken(env, code) {
  const body = new URLSearchParams({
    grant_type: 'authorization_code',
    client_id: env.KAKAO_REST_API_KEY,
    redirect_uri: REDIRECT_URI,
    code,
  });
  if (env.KAKAO_CLIENT_SECRET) body.set('client_secret', env.KAKAO_CLIENT_SECRET);

  const response = await fetch('https://kauth.kakao.com/oauth/token', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded;charset=utf-8' },
    body,
  });
  if (!response.ok) {
    console.error('카카오 토큰 받기 실패:', response.status, await response.text());
    return null;
  }
  const data = await response.json();
  return data && typeof data.access_token === 'string' ? data.access_token : null;
}

// 카카오 회원번호와 이메일 받기
async function fetchKakaoUser(accessToken) {
  const response = await fetch('https://kapi.kakao.com/v2/user/me', {
    headers: { Authorization: `Bearer ${accessToken}` },
  });
  if (!response.ok) {
    console.error('카카오 회원 정보 받기 실패:', response.status, await response.text());
    return null;
  }
  const data = await response.json();
  if (!data || data.id == null) return null;
  const account = data.kakao_account || {};
  // 카카오가 "확인된 이메일"이라고 한 경우만 저장
  const email =
    typeof account.email === 'string' && account.is_email_valid !== false && account.is_email_verified !== false
      ? account.email.slice(0, 254)
      : null;
  return { providerUserId: String(data.id), email };
}

// ===== members 표 =====

async function findMember(env, providerUserId) {
  return env.DB.prepare(
    'SELECT id, nickname FROM members WHERE provider = ?1 AND provider_user_id = ?2'
  )
    .bind(PROVIDER, providerUserId)
    .first();
}

// 처음 온 사람 저장 (동시에 두 번 눌러도 한 번만 저장됨)
async function createMember(env, providerUserId, email) {
  await env.DB.prepare(
    `INSERT INTO members (provider, provider_user_id, email)
     VALUES (?1, ?2, ?3)
     ON CONFLICT (provider, provider_user_id) DO NOTHING`
  )
    .bind(PROVIDER, providerUserId, email)
    .run();
  return findMember(env, providerUserId);
}

// 닉네임 입력용 입장권 새로 만들기 → 쿠키 문장 돌려줌
async function issueSignupToken(env, memberId) {
  const token = makeRandomText(32);
  const tokenHash = await sha256Text(token);
  await env.DB.prepare(
    `UPDATE members
     SET signup_token = ?1, signup_token_created_at = datetime('now', '+9 hours')
     WHERE id = ?2`
  )
    .bind(tokenHash, memberId)
    .run();
  return `${TOKEN_COOKIE}=${token}; Max-Age=${TOKEN_MAX_AGE_SECONDS}; Path=/api/nickname; HttpOnly; Secure; SameSite=Lax`;
}

// 로그인 처리: 최근 로그인 날짜 갱신 + 홈에 닉네임 쪽지
async function loginMember(env, member) {
  await env.DB.prepare(
    "UPDATE members SET last_login_at = datetime('now', '+9 hours') WHERE id = ?1"
  )
    .bind(member.id)
    .run();
  return `${NICKNAME_COOKIE}=${encodeURIComponent(member.nickname)}; Max-Age=${NICKNAME_MAX_AGE_SECONDS}; Path=/; Secure; SameSite=Lax`;
}

// ===== 입구 =====

export async function onRequestGet({ request, env }) {
  const url = new URL(request.url);
  const origin = url.origin;

  // 1) state 확인 (가입/로그인 구분 + 위조 방지)
  const state = url.searchParams.get('state') || '';
  const dot = state.indexOf('.');
  const mode = state.slice(0, dot) === 'login' ? 'login' : 'signup';
  const backPage = mode === 'login' ? '/login.html' : '/signup.html';
  const nonce = dot > -1 ? state.slice(dot + 1) : '';
  const savedNonce = readCookie(request, STATE_COOKIE);
  if (!nonce || !savedNonce || !safeEqual(nonce, savedNonce)) {
    return redirectTo(origin, backPage + '?msg=expired');
  }

  // 2) 카카오 화면에서 [취소]를 누른 경우
  if (url.searchParams.get('error')) {
    return redirectTo(origin, backPage + '?msg=cancel');
  }
  const code = url.searchParams.get('code');
  if (!code) return redirectTo(origin, backPage + '?msg=error');

  if (!env.DB || !env.KAKAO_REST_API_KEY) {
    console.error('D1 바인딩 "DB" 또는 Secret "KAKAO_REST_API_KEY"가 설정되지 않았습니다.');
    return redirectTo(origin, backPage + '?msg=error');
  }

  try {
    // 3) 카카오에서 회원번호 받기
    const accessToken = await fetchKakaoAccessToken(env, code);
    if (!accessToken) return redirectTo(origin, backPage + '?msg=error');
    const kakaoUser = await fetchKakaoUser(accessToken);
    if (!kakaoUser) return redirectTo(origin, backPage + '?msg=error');

    // 4) members 표에서 찾기
    let member = await findMember(env, kakaoUser.providerUserId);

    if (!member) {
      // 처음 온 사람
      if (mode === 'login') return redirectTo(origin, '/signup.html?msg=need_signup');
      member = await createMember(env, kakaoUser.providerUserId, kakaoUser.email);
      if (!member) return redirectTo(origin, backPage + '?msg=error');
    }

    if (!member.nickname) {
      // 가입했지만 닉네임이 아직 없음 → 새 입장권 들고 닉네임 화면으로
      const tokenCookie = await issueSignupToken(env, member.id);
      return redirectTo(origin, '/nickname.html', [tokenCookie]);
    }

    // 가입 완료한 회원 → 로그인 처리
    const nicknameCookie = await loginMember(env, member);
    if (mode === 'signup') return redirectTo(origin, '/login.html?msg=already', [nicknameCookie]);
    return redirectTo(origin, '/', [nicknameCookie]);
  } catch (error) {
    console.error('카카오 로그인 처리 실패:', String((error && error.message) || error));
    return redirectTo(origin, backPage + '?msg=error');
  }
}
