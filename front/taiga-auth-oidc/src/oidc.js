/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 *
 * taiga-auth-oidc: login method "idp" for the taiga-auth login mask.
 *   start:        redirect to auth-ext/oidc/<idp>/start (invitation: button first)
 *   handleReturn: #oidc_code=… / #oidc_error=… after the callback -> POST auth type "oidc"
 *   capability "reauth"(idp, next): fresh IdP login (used by taiga-auth-tokens)
 */
(function () {
  "use strict";

  const OIDC_ERRORS = {
    mfa_missing: "Your company login did not confirm multi-factor authentication. Sign in with MFA at your identity provider.",
    no_account: "No Taiga account is linked to this login. Ask for an invitation.",
    account_conflict: "An account with this email address already exists. Please contact the Taiga administration.",
    email_unverified: "The email address of your company login is not verified or does not match the provider.",
    invitation_invalid: "The invitation is invalid or expired.",
    expired: "The login took too long or was already used. Please try again.",
    denied: "Login denied.",
    idp_error: "The identity provider reported an error.",
  };

  const STEPS = `
  <div class="taiga-auth-step" ng-if="vm.step == 'idp'">
    <p class="taiga-auth-title">{{ taT('Accept invitation') }}</p>
    <p>{{ taT('Your organization uses {idp}.', {idp: vm.idp.label}) }}</p>
    <button type="button" class="btn-big taiga-auth-primary" ng-click="vm.startIdp()" ng-disabled="vm.busy">{{ taT('Continue with {idp}', {idp: vm.idp.label}) }}</button>
  </div>
`;

  const DE = {
    "Accept invitation": "Einladung annehmen",
    "Your organization uses {idp}.": "Ihre Organisation nutzt {idp}.",
    "Continue with {idp}": "Weiter mit {idp}",
    [OIDC_ERRORS.mfa_missing]: "Ihre Firmenanmeldung hat keine Mehr-Faktor-Authentifizierung bestätigt. Melden Sie sich bei Ihrem Identitätsanbieter mit MFA an.",
    [OIDC_ERRORS.no_account]: "Mit dieser Anmeldung ist kein Taiga-Konto verknüpft. Bitten Sie um eine Einladung.",
    [OIDC_ERRORS.account_conflict]: "Es gibt bereits ein Konto mit dieser E-Mail-Adresse. Bitte wenden Sie sich an die Taiga-Administration.",
    [OIDC_ERRORS.email_unverified]: "Die E-Mail-Adresse Ihrer Firmenanmeldung ist nicht bestätigt oder passt nicht zum Anbieter.",
    [OIDC_ERRORS.invitation_invalid]: "Die Einladung ist ungültig oder abgelaufen.",
    [OIDC_ERRORS.expired]: "Die Anmeldung hat zu lange gedauert oder wurde bereits verwendet. Bitte versuchen Sie es erneut.",
    [OIDC_ERRORS.denied]: "Anmeldung abgelehnt.",
    [OIDC_ERRORS.idp_error]: "Der Identitätsanbieter hat einen Fehler gemeldet.",
  };

  // OIDC codes already processed (the directive can be linked several times during the return)
  const handled = new Set();

  function startUrl(api, slug, params) {
    const q = Object.keys(params).filter((k) => params[k]).map((k) => k + "=" + encodeURIComponent(params[k]));
    return api + "auth-ext/oidc/" + encodeURIComponent(slug) + "/start" + (q.length ? "?" + q.join("&") : "");
  }

  (window.taigaAuthPlugins = window.taigaAuthPlugins || []).push(function (R) {
    R.translations("de", DE);
    R.method("idp", {
      steps: STEPS,

      init(ctx) {
        const vm = ctx.vm;
        vm.startIdp = () => {
          vm.busy = true;
          ctx.svc.$window.location.href = startUrl(ctx.api, vm.idp.slug, {
            next: ctx.nextUrl(), invitation_token: ctx.invitationToken,
          });
        };
      },

      start(ctx, info) {
        ctx.vm.idp = { slug: info.idp, label: info.label };
        if (ctx.invitationToken) { ctx.vm.step = "idp"; return; }
        ctx.vm.startIdp();
      },

      handleReturn(ctx) {
        const vm = ctx.vm;
        const $location = ctx.svc.$location;
        const hash = ($location.hash() || (ctx.svc.$window.location.hash || "").replace(/^#/, ""));
        const params = new URLSearchParams(hash);
        if (!params.has("oidc_code") && !params.has("oidc_error")) return false;
        // Do NOT change the URL before the exchange: a hash-only change via $location triggers a
        // full reload in Taiga's routing (aborts the request). done() clears the hash.
        const key = params.get("oidc_code") || params.get("oidc_error");
        if (handled.has(key)) { vm.step = "loading"; return true; }
        handled.add(key);
        if (params.has("oidc_error")) {
          // leave the hash alone (a hash-only change reloads the page, the message would be lost)
          vm.step = "email";
          vm.error = ctx.t(OIDC_ERRORS[params.get("oidc_error")] || OIDC_ERRORS.denied);
          ctx.notify(vm.error);
          return true;
        }
        vm.step = "loading";
        ctx.svc.$auth.login({ code: params.get("oidc_code") }, "oidc").then(ctx.done, (resp) => {
          vm.step = "email";
          vm.error = ctx.errMsg(resp, ctx.t(OIDC_ERRORS.expired));
          ctx.notify(vm.error);
        });
        return true;
      },
    });

    // fresh IdP login (prompt=login, max_age=0), then back to `next`
    R.provide("reauth", function ($config, $window, idp, next) {
      $window.location.href = startUrl(R.apiBase($config), idp, { reauth: "1", next: next });
    });
  });
})();
