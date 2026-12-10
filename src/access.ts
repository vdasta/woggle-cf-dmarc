import { createRemoteJWKSet, jwtVerify } from "jose";
import type { Env } from "./types";

let keys: ReturnType<typeof createRemoteJWKSet> | undefined;
let keyIssuer: string | undefined;

export async function hasAccess(request: Request, env: Env, ctx: Pick<ExecutionContext, "access">): Promise<boolean> {
  if (!env.ACCESS_AUD) return false;
  if (ctx.access?.aud === env.ACCESS_AUD) return true;

  const assertion = request.headers.get("Cf-Access-Jwt-Assertion");
  const issuer = env.ACCESS_ISSUER;
  if (!assertion || !issuer) return false;
  try {
    if (!keys || keyIssuer !== issuer) {
      keys = createRemoteJWKSet(new URL("/cdn-cgi/access/certs", issuer));
      keyIssuer = issuer;
    }
    await jwtVerify(assertion, keys, {
      issuer, audience: env.ACCESS_AUD, algorithms: ["RS256"], requiredClaims: ["exp"],
    });
    return true;
  } catch {
    return false;
  }
}
