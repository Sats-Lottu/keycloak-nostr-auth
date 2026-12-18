import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { test } from "node:test";
import { setTimeout as delay } from "node:timers/promises";
import { createHash } from "node:crypto";
import { finalizeEvent, generateSecretKey } from "nostr-tools";

const docker = (...args) => execFileSync("docker", args, { encoding: "utf8" }).trim();
const version = readFileSync("pom.xml", "utf8").match(/<version>([^<]+)/)[1];
const jar = resolve("target/keycloak-nostr-auth-" + version + ".jar");

test("Keycloak broker authorization lifecycle", async t => {
    const dir = mkdtempSync(join(tmpdir(), "broker-"));
    t.after(() => rmSync(dir, { recursive: true, force: true }));
    const realm = join(dir, "test-realm.json");
    writeFileSync(realm, JSON.stringify({
        realm: "test", enabled: true, sslRequired: "none",
        identityProviders: [{ alias: "login", providerId: "nostr", enabled: true, config: {} }]
    }));
    const id = docker("run", "-d", "-p", "127.0.0.1::8080",
        "--mount", "type=bind,src=" + jar + ",dst=/opt/keycloak/providers/provider.jar,readonly",
        "--mount", "type=bind,src=" + realm + ",dst=/opt/keycloak/data/import/test-realm.json,readonly",
        "quay.io/keycloak/keycloak:26.8.2", "start-dev", "--import-realm");
    t.after(() => docker("rm", "-f", id));
    const base = "http://" + docker("port", id, "8080/tcp") + "/realms/test";
    for (let i = 0; ; i++) {
        if (await fetch(base).then(r => r.ok, () => false)) break;
        if (i === 240) assert.fail(docker("logs", "--tail", "20", id));
        await delay(1000);
    }

    function start(name) {
        const cookies = join(dir, name);
        const query = new URLSearchParams({
            client_id: "account-console", redirect_uri: base + "/account/",
            response_type: "code", scope: "openid", kc_idp_hint: "login",
            code_challenge_method: "S256", code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        });
        const page = execFileSync("curl", ["-fsSL", "-c", cookies,
            base + "/protocol/openid-connect/auth?" + query], { encoding: "utf8" });
        const field = pattern => page.match(pattern)[1].replaceAll("&amp;", "&");
        const state = field(/name="state" value="([^"]+)"/);
        const token = field(/name="nonce" value="([^"]+)"/);
        function finish(value = token) {
            const response = execFileSync("curl", ["-sS", "-b", cookies, "-w", "\n%{redirect_url}\n%{http_code}",
                "-d", new URLSearchParams({ state, nonce: value }).toString(),
                base + "/broker/login/endpoint/finish"], { encoding: "utf8" });
            const status = Number(response.slice(-3));
            if (status === 500) assert.fail(docker("logs", "--tail", "40", id));
            if (status === 302) {
                const location = response.split("\n").at(-2);
                if (!location) {
                    // Keycloak returns a broker error without a Location for consumed state.
                    assert.deepEqual(JSON.parse(response.split("\n").slice(0, -2).join("\n")),
                        { error: "HTTP 302 Found" });
                    return "broker error";
                }
                const url = new URL(location);
                assert.equal(url.origin + url.pathname, base + "/login-actions/first-broker-login");
                return "accepted";
            }
            return status;
        }
        const url = field(/data-verify="([^"]+)"/);
        assert.equal(url, base + "/broker/login/endpoint/verify");
        let authorization;
        async function approve() {
            if (!authorization) {
                const payload = createHash("sha256").update(token).digest("hex");
                const event = finalizeEvent({
                    kind: 27235, created_at: Math.floor(Date.now() / 1000), content: "",
                    tags: [["u", url], ["method", "POST"], ["payload", payload]]
                }, generateSecretKey());
                authorization = "Nostr " + Buffer.from(JSON.stringify(event)).toString("base64");
            }
            const result = await fetch(url, {
                method: "POST", headers: { authorization, "Content-Type": "text/plain" }, body: token
            });
            assert.ok([204, 401].includes(result.status), "Unexpected status " + result.status);
            return result.status === 204;
        }
        return { token, finish, approve };
    }

    const pending = start("pending");
    const ready = start("ready");
    const deadline = Date.now() + 183_000;

    await t.test("another session cannot consume a valid approval", async () => {
        const a = start("owner");
        const b = start("other");
        assert.notEqual(a.token, b.token);
        assert.equal(await a.approve(), true);
        assert.equal(b.finish(a.token), 400);
        assert.equal(a.finish(), "accepted");
    });

    await t.test("signed authorization and finish are single-use", async () => {
        const a = start("replay");
        assert.equal(await a.approve(), true);
        assert.equal(await a.approve(), false);
        assert.equal(a.finish(), "accepted");
        assert.equal(a.finish(), "broker error");
    });

    // Approval must not restart the three-minute challenge lifetime.
    await delay(15_000);
    assert.equal(await ready.approve(), true);
    await delay(deadline - Date.now());
    await t.test("expired pending challenge rejects a fresh signature", async () => {
        assert.equal(await pending.approve(), false);
    });
    await t.test("approval expires at the original deadline", () => {
        assert.equal(ready.finish(), 400);
    });
});
