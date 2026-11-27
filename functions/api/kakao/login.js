/* 2026-11-27 rev.1 — functions/api/kakao/login.js (카카오 본인 확인 시작 · 처음 만듦)
 *
 * 하는 일: [카카오로 가입하기] / [카카오로 로그인] 버튼을 누르면 카카오 확인 화면으로 보낸다.
 * 주소: GET /api/kakao/login?mode=signup   (가입)
 *       GET /api/kakao/login?mode=login    (로그인)
 * 필요: Secret "KAKAO_REST_API_KEY"
 *
 * 위조 방지: 일회용 무작위 값(state)을 만들어 10분짜리 숨은 쿠키에 넣고, 카카오에도 같이 보낸다.
 *            돌아왔을 때(callback.js) 두 값이 같아야만 진행한다.
 */

const REDIRECT_URI = 'https://ai-sample-c2w.pages.dev/api/kakao/callback';
const STATE_COOKIE = 'kakao_state';
const STATE_MAX_AGE_SECONDS = 600; // 10분

function makeRandomText(byteLength) {
  const bytes = crypto.getRandomValues(new Uint8Array(byteLength));
  let text = '';
  for (const byte of bytes) text += String.fromCharCode(byte);
  return btoa(text).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export async function onRequestGet({ request, env }) {
  const url = new URL(request.url);
  const mode = url.searchParams.get('mode') === 'login' ? 'login' : 'signup';
  const backPage = mode === 'login' ? '/login.html' : '/signup.html';

  if (!env.KAKAO_REST_API_KEY) {
    console.error('Secret "KAKAO_REST_API_KEY"가 설정되지 않았습니다.');
    return Response.redirect(new URL(backPage + '?msg=error', url.origin).toString(), 302);
  }

  // state = "가입/로그인 구분.무작위값"
  const nonce = makeRandomText(24);
  const state = mode + '.' + nonce;

  const kakaoUrl = new URL('https://kauth.kakao.com/oauth/authorize');
  kakaoUrl.searchParams.set('response_type', 'code');
  kakaoUrl.searchParams.set('client_id', env.KAKAO_REST_API_KEY);
  kakaoUrl.searchParams.set('redirect_uri', REDIRECT_URI);
  kakaoUrl.searchParams.set('state', state);

  return new Response(null, {
    status: 302,
    headers: {
      Location: kakaoUrl.toString(),
      'Set-Cookie': `${STATE_COOKIE}=${nonce}; Max-Age=${STATE_MAX_AGE_SECONDS}; Path=/api/kakao; HttpOnly; Secure; SameSite=Lax`,
      'Cache-Control': 'no-store',
    },
  });
}
