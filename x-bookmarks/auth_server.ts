/**
 * X API OAuth 2.0 Authorization Code Flow with PKCE の認可サーバ。
 *
 * `pnpm start -- --x-auth` 実行時のみ起動する短命サーバ。
 * ブラウザで /auth/login → X 認可画面 → /auth/callback に戻ってくる流れを処理し、
 * アクセストークン/リフレッシュトークンを <vault>/__skills/pipeline/x_tokens.json に保存して終了する。
 *
 * 依存を増やさないために Node 組み込み `http` モジュールを使用 (Express 不要)。
 */
import http from 'http';
import crypto from 'crypto';
import { URL } from 'url';
import { exec } from 'child_process';
import { saveTokens, getTokensPath } from './tokens';
import { StoredTokens } from './types';

const AUTHORIZE_ENDPOINT = 'https://x.com/i/oauth2/authorize';
const TOKEN_ENDPOINT = 'https://api.x.com/2/oauth2/token';

const SCOPES = ['tweet.read', 'users.read', 'bookmark.read', 'offline.access'];

// Listen on loopback only, so other hosts on the network cannot reach the
// short-lived callback server.
const AUTH_LISTEN_HOST = '127.0.0.1';
// Browsers usually try ::1 first for `localhost`. Holding [::1]:port as well
// keeps another local account from taking the login page and the callback.
const AUTH_LISTEN_HOST_V6 = '::1';

/**
 * What to do when the [::1] listener cannot start. Only "this machine has no
 * IPv6 loopback" is safe to ignore: then `localhost` cannot reach ::1 either.
 * Anything else (EADDRINUSE above all: someone else holds [::1]:port) stops
 * the auth server before the browser is sent anywhere.
 */
export function ipv6ListenFailureAction(code: string | undefined): 'continue-ipv4-only' | 'abort' {
  return code === 'EADDRNOTAVAIL' || code === 'EAFNOSUPPORT' ? 'continue-ipv4-only' : 'abort';
}

function listenOn(server: http.Server, port: number, host: string): Promise<void> {
  return new Promise((resolve, reject) => {
    const onError = (err: Error): void => {
      server.off('listening', onListening);
      reject(err);
    };
    const onListening = (): void => {
      server.off('error', onError);
      resolve();
    };
    server.once('error', onError);
    server.once('listening', onListening);
    server.listen(port, host);
  });
}

/**
 * Accept only the Host values a local browser sends for this port. Any other
 * Host (a DNS-rebound name, a different port) is refused before routing.
 */
export function isAllowedAuthHost(host: string | undefined, port: number): boolean {
  if (!host) return false;
  const normalized = host.toLowerCase();
  const allowed = [`localhost:${port}`, `${AUTH_LISTEN_HOST}:${port}`];
  // Browsers omit the default HTTP port from Host, so port 80 also arrives bare.
  if (port === 80) allowed.push('localhost', AUTH_LISTEN_HOST);
  return allowed.includes(normalized);
}

function base64UrlEncode(buffer: Buffer): string {
  return buffer
    .toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/g, '');
}

export function randomBase64Url(bytes = 32): string {
  return base64UrlEncode(crypto.randomBytes(bytes));
}

export function codeChallengeFromVerifier(verifier: string): string {
  return base64UrlEncode(crypto.createHash('sha256').update(verifier).digest());
}

export function buildAuthorizeUrl(params: {
  clientId: string;
  redirectUri: string;
  state: string;
  codeChallenge: string;
  scopes: string[];
}): string {
  const url = new URL(AUTHORIZE_ENDPOINT);
  url.searchParams.set('response_type', 'code');
  url.searchParams.set('client_id', params.clientId);
  url.searchParams.set('redirect_uri', params.redirectUri);
  url.searchParams.set('scope', params.scopes.join(' '));
  url.searchParams.set('state', params.state);
  url.searchParams.set('code_challenge', params.codeChallenge);
  url.searchParams.set('code_challenge_method', 'S256');
  return url.toString();
}

function buildTokenHeaders(clientId: string, clientSecret: string): Record<string, string> {
  const headers: Record<string, string> = {
    'Content-Type': 'application/x-www-form-urlencoded',
  };
  if (clientSecret) {
    const basic = Buffer.from(`${clientId}:${clientSecret}`).toString('base64');
    headers.Authorization = `Basic ${basic}`;
  }
  return headers;
}

async function exchangeCodeForToken(
  code: string,
  verifier: string,
  clientId: string,
  clientSecret: string,
  redirectUri: string
): Promise<StoredTokens> {
  const body = new URLSearchParams();
  body.set('code', code);
  body.set('grant_type', 'authorization_code');
  body.set('client_id', clientId);
  body.set('redirect_uri', redirectUri);
  body.set('code_verifier', verifier);

  const res = await fetch(TOKEN_ENDPOINT, {
    method: 'POST',
    headers: buildTokenHeaders(clientId, clientSecret),
    body: body.toString(),
  });
  const json: any = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(`Token exchange failed: ${res.status} ${JSON.stringify(json)}`);
  }
  return {
    access_token: json.access_token,
    refresh_token: json.refresh_token,
    token_type: json.token_type,
    expires_in: json.expires_in,
    scope: json.scope,
    obtained_at: new Date().toISOString(),
  };
}

function tryOpenBrowser(url: string): void {
  const cmd =
    process.platform === 'darwin' ? `open "${url}"` :
    process.platform === 'win32' ? `start "" "${url}"` :
    `xdg-open "${url}"`;
  exec(cmd, err => {
    if (err) {
      // ブラウザ自動起動は best-effort。失敗してもユーザーが手動で開けば良い。
    }
  });
}

export async function runAuthServer(): Promise<void> {
  const clientId = process.env.X_CLIENT_ID;
  const clientSecret = process.env.X_CLIENT_SECRET ?? '';
  const port = Number(process.env.X_AUTH_PORT ?? 3737);
  const redirectUri = process.env.X_REDIRECT_URI ?? `http://localhost:${port}/auth/callback`;

  if (!clientId) {
    console.error('❌ X_CLIENT_ID が未設定です。.env に設定してください。');
    console.error('   X Developer Portal で OAuth 2.0 App を作り、Client ID を取得してください。');
    process.exit(1);
  }

  const pkce = new Map<string, { verifier: string }>();

  // 非同期ハンドラを名前付き関数に切り出し、createServer には void 返却の
  // 同期ラッパを渡す (typescript/no-misused-promises 対応)。
  // ハンドラ rejection はラッパの .catch で 500 応答 + ログに集約する。
  const handleRequest = async (
    req: http.IncomingMessage,
    res: http.ServerResponse
  ): Promise<void> => {
    if (!isAllowedAuthHost(req.headers.host, port)) {
      res.writeHead(400, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('Bad Host');
      return;
    }

    const reqUrl = new URL(req.url ?? '/', `http://localhost:${port}`);

    if (reqUrl.pathname === '/' || reqUrl.pathname === '/auth/login') {
      const state = randomBase64Url(24);
      const verifier = randomBase64Url(48);
      const challenge = codeChallengeFromVerifier(verifier);
      pkce.set(state, { verifier });
      const redirect = buildAuthorizeUrl({
        clientId,
        redirectUri,
        state,
        codeChallenge: challenge,
        scopes: SCOPES,
      });
      res.writeHead(302, { Location: redirect });
      res.end();
      return;
    }

    if (reqUrl.pathname === '/auth/callback') {
      const code = reqUrl.searchParams.get('code') ?? '';
      const state = reqUrl.searchParams.get('state') ?? '';
      const saved = pkce.get(state);
      if (!code || !state || !saved) {
        res.writeHead(400, { 'Content-Type': 'text/plain; charset=utf-8' });
        res.end('認可失敗: code / state が不正です。');
        return;
      }
      try {
        const tokens = await exchangeCodeForToken(code, saved.verifier, clientId, clientSecret, redirectUri);
        saveTokens(tokens);
        pkce.delete(state);
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end(`
          <!doctype html>
          <html><body style="font-family: sans-serif; padding: 2rem;">
            <h1>✅ X 認証成功</h1>
            <p>トークンを保存しました: <code>${getTokensPath()}</code></p>
            <p>このタブは閉じて構いません。ターミナルに戻ってください。</p>
          </body></html>
        `);
        console.log(`✅ X OAuth 認証成功。トークン保存先: ${getTokensPath()}`);
        console.log(`   refresh_token: ${tokens.refresh_token ? 'あり' : 'なし (offline.access 未付与?)'}`);
        closeAllAndExit();
      } catch (e: any) {
        res.writeHead(500, { 'Content-Type': 'text/plain; charset=utf-8' });
        res.end(`トークン交換失敗: ${e.message}`);
        console.error(`❌ ${e.message}`);
      }
      return;
    }

    res.writeHead(404, { 'Content-Type': 'text/plain' });
    res.end('Not found');
  };

  const onRequest = (req: http.IncomingMessage, res: http.ServerResponse): void => {
    handleRequest(req, res).catch((err: unknown) => {
      const msg = err instanceof Error ? err.message : String(err);
      console.error(`❌ [x-auth] リクエスト処理エラー: ${msg}`);
      if (!res.headersSent) {
        res.writeHead(500, { 'Content-Type': 'text/plain; charset=utf-8' });
      }
      res.end('Internal error');
    });
  };
  const serverV4 = http.createServer(onRequest);
  const serverV6 = http.createServer(onRequest);

  // Close both listeners (one may never have started) and then exit.
  const closeAllAndExit = (): void => {
    let pending = 2;
    const done = (): void => {
      pending -= 1;
      if (pending === 0) process.exit(0);
    };
    serverV4.close(done);
    serverV6.close(done);
  };

  // Take [::1] first: if it is already held, stop before opening the browser.
  try {
    await listenOn(serverV6, port, AUTH_LISTEN_HOST_V6);
  } catch (err: unknown) {
    const code = (err as NodeJS.ErrnoException).code;
    if (ipv6ListenFailureAction(code) === 'abort') {
      console.error(`❌ [::1]:${port} で待ち受けられません (${code ?? String(err)})。`);
      if (code === 'EADDRINUSE') {
        console.error('   同じ port を別のプロセスが使っています。止めてから --x-auth をやり直してください。');
      }
      process.exit(1);
    }
    console.warn(`⚠️ この環境では IPv6 loopback が使えないため、127.0.0.1 だけで待ち受けます (${code})。`);
  }
  try {
    await listenOn(serverV4, port, AUTH_LISTEN_HOST);
  } catch (err: unknown) {
    const code = (err as NodeJS.ErrnoException).code;
    console.error(`❌ ${AUTH_LISTEN_HOST}:${port} で待ち受けられません (${code ?? String(err)})。`);
    serverV6.close(() => process.exit(1));
    return;
  }

  const loginUrl = `http://localhost:${port}/auth/login`;
  console.log('');
  console.log('🔐 X OAuth 認可サーバを起動しました。');
  console.log(`   ${loginUrl}`);
  console.log('   ブラウザで上記を開いて X の認可を完了してください。');
  console.log('   (ブラウザが自動起動しない場合は手動で開いてください)');
  console.log('');
  tryOpenBrowser(loginUrl);
}

export const __test = {
  AUTH_LISTEN_HOST,
  AUTH_LISTEN_HOST_V6,
  buildAuthorizeUrl,
  codeChallengeFromVerifier,
  ipv6ListenFailureAction,
  isAllowedAuthHost,
  listenOn,
  randomBase64Url,
};
