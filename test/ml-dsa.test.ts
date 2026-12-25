import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { exportJWK, generateKeyPair, SignJWT } from "jose";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { JwtVerifier } from "../src/jwks";

const ISS = "https://identity.authio.test";
const claims = { sub: "mci_a", token_type: "m2m", project_id: "proj_a" };

// WebCrypto gained ML-DSA in Node 24.7; older runtimes cannot make a key.
const mldsa = await generateKeyPair("ML-DSA-65", { extractable: true }).catch(() => null);

describe("ML-DSA-65 tokens", () => {
  let server: Server;
  let url: string;
  let ed: Awaited<ReturnType<typeof generateKeyPair>>;
  const requested: string[] = [];

  beforeAll(async () => {
    ed = await generateKeyPair("EdDSA", { extractable: true });
    const keys: object[] = [
      { ...(await exportJWK(ed.publicKey)), alg: "EdDSA", use: "sig", kid: "ed" },
      mldsa
        ? { ...(await exportJWK(mldsa.publicKey)), alg: "ML-DSA-65", use: "sig", kid: "pq" }
        : { kty: "AKP", alg: "ML-DSA-65", use: "sig", kid: "pq", pub: "AAAA" },
    ];
    server = createServer((req, res) => {
      requested.push(req.url ?? "");
      res.setHeader("content-type", "application/json").end(JSON.stringify({ keys }));
    }).listen(0);
    await new Promise((r) => server.once("listening", r));
    url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  });
  afterAll(() => server.close());

  const sign = (alg: string, kid: string, key: CryptoKey) =>
    new SignJWT(claims)
      .setProtectedHeader({ alg, kid })
      .setIssuer(ISS)
      .setAudience("authio")
      .setExpirationTime("1h")
      .sign(key);

  it("still verifies EdDSA tokens when the key set contains an ML-DSA key", async () => {
    const v = new JwtVerifier(url, ISS, "authio", "proj_a");
    const got = await v.verify(await sign("EdDSA", "ed", ed.privateKey));
    expect(got.sub).toBe("mci_a");
    expect(requested).toContain("/v1/auth/.well-known/jwks.json?alg=all");
  });

  it.skipIf(!mldsa)("verifies ML-DSA-65 tokens and rejects a wrong key", async () => {
    const v = new JwtVerifier(url, ISS, "authio", "proj_a");
    const got = await v.verify(await sign("ML-DSA-65", "pq", mldsa!.privateKey));
    expect(got.project_id).toBe("proj_a");
    const other = await generateKeyPair("ML-DSA-65");
    await expect(v.verify(await sign("ML-DSA-65", "pq", other.privateKey))).rejects.toThrow();
  });
});
