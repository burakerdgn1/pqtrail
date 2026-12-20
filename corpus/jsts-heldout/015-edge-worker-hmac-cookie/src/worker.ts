import { signValue, unsignValue } from './cookie';

interface Env {
  COOKIE_SECRET: string;
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const cookie = request.headers.get('cookie')?.match(/sid=([^;]+)/)?.[1];
    const session = cookie ? await unsignValue(cookie, env.COOKIE_SECRET) : null;
    if (session) return new Response(`hello ${session}`);
    const fresh = await signValue(crypto.randomUUID(), env.COOKIE_SECRET);
    return new Response('welcome', { headers: { 'set-cookie': `sid=${fresh}; HttpOnly; Secure` } });
  },
};
