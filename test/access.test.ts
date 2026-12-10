import { describe, expect, it, vi } from "vitest";
import { exportJWK, generateKeyPair, SignJWT } from "jose";
import { hasAccess } from "../src/access";
import type { Env } from "../src/types";

describe("hostname Access assertions", () => {
  it("validates the signed assertion when the runtime context is absent", async () => {
    const issuer = "https://team.example.test";
    const env = { ACCESS_ISSUER: issuer, ACCESS_AUD: "dashboard" } as Env;
    const pair = await generateKeyPair("RS256");
    const jwk = await exportJWK(pair.publicKey);
    const fetchKeys = vi.spyOn(globalThis, "fetch").mockResolvedValue(Response.json({ keys: [jwk] }));
    try {
      for (const [audience, accepted] of [["dashboard", true], ["other", false]] as const) {
        const token = await new SignJWT({}).setProtectedHeader({ alg: "RS256" })
          .setIssuer(issuer).setAudience(audience).setExpirationTime("5m").sign(pair.privateKey);
        const request = new Request("https://example.test", { headers: { "Cf-Access-Jwt-Assertion": token } });
        expect(await hasAccess(request, env, {})).toBe(accepted);
      }
    } finally {
      fetchKeys.mockRestore();
    }
  });
});
