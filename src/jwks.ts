import { createRemoteJWKSet, jwtVerify, type JWTPayload } from "jose";
import { AuthioError } from "./errors";
import type { SessionDenylist } from "./webhook";
import { SDK } from "./version";

/**
 * Signature algorithms Authio issues. ML-DSA-65 (FIPS 204, RFC 9964) is
 * used only for M2M clients that opted in, and needs a runtime whose
 * WebCrypto implements it (Node 24.7+). On older runtimes an ML-DSA
 * token is rejected; EdDSA tokens are unaffected.
 */
const ACCEPTED_ALGS = ["EdDSA", "ML-DSA-65"];

/**
 * Authio access-token claim shape.
 *
 * Generic over `TClaims` so customers using the custom-claims
 * feature get typed access to their own merged claims:
 *
 *   const claims = await verifier.verify<{
 *     stripe_customer_id: string;
 *     plan: "free" | "pro" | "enterprise";
 *   }>(token);
 *   claims.stripe_customer_id; // typed string
 *
 * For user tokens, `sub` is the user_id and `sid` carries the session
 * id. For M2M tokens (client-credentials grant) `sub` is the
 * client_id, `token_type` is "m2m", and `scopes` carries the granted
 * scope set.
 */
export type AuthioClaims<TClaims extends Record<string, unknown> = Record<string, never>> =
  JWTPayload & {
    sub: string;
    /** The active organization for this token. Empty string if the user has not yet selected an org. */
    act_org?: string;
    /** The active role within `act_org`. */
    act_role?: string;
    /** Session ID. Absent on M2M tokens. */
    sid?: string;
    /** "m2m" for client-credentials tokens; undefined / "user" otherwise. */
    token_type?: "user" | "m2m";
    /** Public client_id on M2M tokens (also stamped into `sub`). */
    client_id?: string;
    /**
     * The Authio project (tenant) this token was minted for.
     *
     * Present on M2M tokens, and on user tokens issued after the
     * 2026-07 auth-core release. Configure `projectId` on the client
     * to have the SDK check it — see {@link JwtVerifier}.
     */
    project_id?: string;
    /** Array form of OAuth-2 scopes on M2M tokens. */
    scopes?: string[];
    /** Space-joined OAuth-2 scope claim on M2M tokens. */
    scope?: string;
    /** True when the session was minted by an Authio operator impersonating the user. */
    is_impersonation?: boolean;
    /** Admin's user_id when is_impersonation is true. */
    impersonator_user_id?: string;
    /** Admin's email when is_impersonation is true. */
    impersonator_email?: string;
    /** impersonation_grants row id when is_impersonation is true. */
    imp_grant_id?: string;
    /**
     * Feature Flags. The enabled, include_in_token flag slugs for
     * this (project, org, user) at mint time. Absent when the project
     * has no flags configured. Read it via the `hasFlag(session, slug)`
     * helper rather than poking at the raw claim.
     */
    flags?: string[];
  } & TClaims;

/**
 * Verifier wraps a remote JWKS fetcher with caching. Spawn one per
 * `apiUrl` and reuse — fetching JWKS on every request is wasteful.
 *
 * ## Why you should set `projectId`
 *
 * Authio signs every tenant's tokens with the same key, issuer and
 * audience. Signature, `iss` and `aud` therefore prove the token came
 * from Authio — they do NOT prove it was minted for *your* project.
 * Without a tenant check, someone who signs up for their own Authio
 * project, creates a user called `ceo@your-company.com` there, and
 * sends you that token passes every other check in this verifier.
 *
 * Passing `projectId` closes that: a token naming a different project
 * is rejected. Leave it unset and you keep the old behaviour, with a
 * one-time warning.
 */
export class JwtVerifier {
  private readonly jwks: ReturnType<typeof createRemoteJWKSet>;

  constructor(
    private readonly apiUrl: string,
    private readonly issuer: string,
    private readonly audience: string,
    private readonly projectId?: string,
    /**
     * Session denylist fed by `handleAuthioWebhook` on session.revoked
     * webhooks (revocation-signals Phase 1). When set, a structurally
     * valid token whose `sid` is denylisted is rejected — closing the
     * window where an offline-verified JWT outlives its revoked Authio
     * session. Use a shared adapter (Redis) on multi-instance deploys.
     */
    private readonly sessionDenylist?: SessionDenylist,
    /** `name/version` of the library wrapping this one; it reports its own name. */
    sdk: string = SDK,
    /**
     * Skip the tenant check on purpose. Defaults to false. Only for tooling
     * that verifies tokens for several Authio projects. Without a projectId
     * and without this flag, verify() throws config_error.
     */
    private readonly allowAnyProject: boolean = false,
  ) {
    this.jwks = createRemoteJWKSet(
      new URL(this.apiUrl.replace(/\/$/, "") + "/v1/auth/.well-known/jwks.json?alg=all"),
      {
        cooldownDuration: 30_000,
        cacheMaxAge: 600_000,
        headers: {
          "X-Authio-SDK": sdk,
          ...(projectId ? { "X-Authio-Project": projectId } : {}),
        },
      },
    );
  }

  /**
   * Verify an Authio access token. `TClaims` is the type of the
   * customer's custom claims. Defaults to an empty record
   * for callers that haven't configured custom claims.
   */
  async verify<TClaims extends Record<string, unknown> = Record<string, never>>(
    token: string,
  ): Promise<AuthioClaims<TClaims>> {
    // Refuse before any JWKS request: without a project id the tenant
    // check cannot run, and a verifier must not accept tokens that way.
    if (!this.projectId && !this.allowAnyProject) {
      throw new AuthioError({
        code: "config_error",
        message:
          "authio: token verification needs your project id. Set projectId on the Authio client " +
          "or the AUTHIO_PROJECT_ID environment variable. Only tooling that verifies tokens for " +
          "several projects should set allowAnyProject: true.",
        status: 0,
      });
    }
    const { payload } = await jwtVerify(token, this.jwks, {
      issuer: this.issuer,
      audience: this.audience,
      algorithms: ACCEPTED_ALGS,
    });
    if (!payload.sub) {
      throw new Error("authio: token missing sub claim");
    }
    this.assertTenant(payload);
    // Revocation-signals Phase 1: refuse tokens whose session was
    // revoked (session.revoked webhook → denylist). Only when a
    // denylist was configured; absent one, behaviour is unchanged.
    if (
      this.sessionDenylist &&
      typeof payload.sid === "string" &&
      payload.sid &&
      (await this.sessionDenylist.has(payload.sid))
    ) {
      throw new Error("authio: session revoked");
    }
    return payload as AuthioClaims<TClaims>;
  }

  /**
   * Tenant binding.
   *
   * A MISMATCH is rejected outright: the token demonstrably belongs to
   * another project, which is the cross-tenant forgery this check
   * exists for, and no legitimate token for your project can look like
   * that.
   *
   * An ABSENT claim is now also rejected. It was warn-only while
   * pre-`project_id` sessions were still live; with a 30-day maximum
   * refresh window those aged out long ago, and accepting an absent
   * claim meant the one check that attributes a token to your tenant
   * could be skipped by a token that simply did not carry it.
   */
  private assertTenant(payload: JWTPayload): void {
    const claimed = typeof payload.project_id === "string" ? payload.project_id : undefined;

    // Only reached without a projectId when allowAnyProject was set.
    if (!this.projectId) {
      return;
    }

    if (claimed === undefined) {
      // Was warn-only during the rollout of the project_id claim, to
      // avoid signing out sessions minted before auth-core emitted it.
      // The longest refresh window is 30 days, so every such session
      // expired well before 2026-09 and the softness is now pure
      // downside: it let a token with the claim stripped or absent slip
      // past the check that exists to catch exactly that.
      throw new Error(
        `authio: token carries no project_id claim, so it cannot be attributed to project ${this.projectId}`,
      );
    }

    if (claimed !== this.projectId) {
      throw new Error(
        `authio: token was issued for project ${claimed}, not ${this.projectId}`,
      );
    }
  }
}
