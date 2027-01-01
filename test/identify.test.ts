import { createServer, type IncomingHttpHeaders } from "node:http";
import { expect, it } from "vitest";
import pkg from "../package.json";
import { Authio, JwtVerifier } from "../src/index";

it("sends its real version on API calls", async () => {
  const agents: Array<string | null> = [];
  const authio = new Authio({
    apiKey: "sk_test_x",
    projectId: "proj_1",
    fetch: async (_url, init) => {
      agents.push(new Headers(init?.headers).get("user-agent"));
      return new Response(JSON.stringify({ data: [] }), { headers: { "content-type": "application/json" } });
    },
  });
  await authio.users.get("user_1");
  expect(agents).toEqual([`authio-node/${pkg.version}`]);
});

it("says which library and project is fetching the signing keys", async () => {
  const seen: IncomingHttpHeaders[] = [];
  const server = createServer((req, res) => {
    seen.push(req.headers);
    res.end('{"keys":[]}');
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  const url = `http://127.0.0.1:${(server.address() as { port: number }).port}`;
  const token = "eyJhbGciOiJFZERTQSIsImtpZCI6ImsifQ.eyJzdWIiOiJ1In0.AAAA";
  await new JwtVerifier(url, "i", "a", "proj_1").verify(token).catch(() => {});
  await new JwtVerifier(url, "i", "a", undefined, undefined, "svelte/9.9.9", true).verify(token).catch(() => {});
  await new Promise((r) => server.close(r));
  expect(seen[0]).toMatchObject({ "x-authio-sdk": `node/${pkg.version}`, "x-authio-project": "proj_1" });
  expect(seen[1]?.["x-authio-sdk"]).toBe("svelte/9.9.9");
  expect(seen[1]).not.toHaveProperty("x-authio-project");
});
