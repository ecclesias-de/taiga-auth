/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 *
 * taiga-auth-tokens: user settings "Access tokens" (tg-taiga-auth-tokens): API tokens for scripts,
 * integrations and agents (for yourself and your own agent accounts). Fresh proof: TOTP (local accounts, needs taiga-auth-mfa in the
 * backend) or a fresh IdP login via the capability "reauth" (provided by taiga-auth-oidc).
 */
(function () {
  "use strict";

  const TEMPLATE = `
<section class="taiga-auth-settings taiga-auth-tokens">
  <h2>{{ taT('Access tokens') }}</h2>
  <p class="taiga-auth-hint">{{ taT('Access tokens let scripts, integrations and agents (e.g. taiga-mcp) use the Taiga API on your behalf. Limit them to what they need and revoke them when they are no longer used.') }}</p>

  <form ng-submit="tk.create()" ng-if="tk.data" class="taiga-auth-step">
    <h3>{{ taT('Create new token') }}</h3>
    <input type="text" name="name" ng-model="tk.form.name" placeholder="{{ taT('Name, e.g. CI pipeline or taiga-mcp laptop') }}" required>
    <label ng-if="tk.data.targets.length > 1">{{ taT('For') }} <select name="user_id" ng-model="tk.form.user_id"
            ng-options="t.id as t.full_name for t in tk.data.targets"></select></label>
    <label>{{ taT('Permission') }} <select name="scope" ng-model="tk.form.scope">
      <option value="read">{{ taT('read only') }}</option><option value="write">{{ taT('read and write') }}</option></select></label>
    <label>{{ taT('Valid for (days, max. {max})', {max: tk.data.max_days}) }}
      <input type="number" name="expires_in_days" ng-model="tk.form.expires_in_days" min="1" max="{{ tk.data.max_days }}"></label>
    <input type="text" name="totp_code" ng-if="tk.data.mode == 'local_mfa'" ng-model="tk.form.totp_code"
           inputmode="numeric" maxlength="8" placeholder="{{ taT('Current TOTP code') }}" autocomplete="one-time-code">
    <p class="taiga-auth-hint" ng-if="tk.data.mode == 'idp'">{{ taT('Creating a token requires a company login from the last 10 minutes.') }}</p>
    <button class="btn-small" type="submit">{{ taT('Create token') }}</button>
    <button class="btn-small" type="button" ng-if="tk.reauth && tk.canReauth" ng-click="tk.reauthenticate()">{{ taT('Sign in again with company login') }}</button>
  </form>

  <div class="taiga-auth-newtoken" ng-if="tk.created">
    <p><b>{{ taT('New token (shown only now – copy it now):') }}</b></p>
    <code class="taiga-auth-secret taiga-auth-token-plain">{{ tk.created.token }}</code>
    <p><a href="" ng-click="tk.created = null">{{ taT('Done') }}</a></p>
  </div>

  <h3>{{ taT('Tokens') }}</h3>
  <table ng-if="tk.data.tokens.length">
    <tr><th>{{ taT('Name') }}</th><th>{{ taT('For') }}</th><th>{{ taT('Permission') }}</th><th>{{ taT('Expires') }}</th><th>{{ taT('Last used') }}</th><th></th></tr>
    <tr ng-repeat="t in tk.data.tokens" ng-class="{'taiga-auth-inactive': !t.active}">
      <td>{{ t.name }}<br><code>{{ t.prefix }}…</code></td>
      <td>{{ t.user.full_name }}</td>
      <td>{{ t.scopes.join(", ") }}</td>
      <td>{{ t.expires_at | date:'dd.MM.yyyy' }}</td>
      <td>{{ t.last_used_at ? (t.last_used_at | date:'dd.MM.yyyy HH:mm') : '–' }}</td>
      <td><button class="btn-small" ng-if="t.active" ng-click="tk.revoke(t)">{{ taT('Revoke') }}</button>
          <span ng-if="t.revoked_at">{{ taT('revoked') }}</span><span ng-if="!t.revoked_at && !t.active">{{ taT('expired') }}</span></td>
    </tr>
  </table>
  <p ng-if="tk.data && !tk.data.tokens.length">{{ taT('No tokens yet.') }}</p>
</section>`;

  const DE = {
    "Access tokens": "Zugriffstoken",
    "Access tokens let scripts, integrations and agents (e.g. taiga-mcp) use the Taiga API on your behalf. Limit them to what they need and revoke them when they are no longer used.":
      "Mit Zugriffstoken können Skripte, Integrationen und Agenten (z. B. taiga-mcp) die Taiga-API in Ihrem Namen nutzen. Geben Sie ihnen nur die nötigen Rechte und widerrufen Sie Token, die nicht mehr gebraucht werden.",
    "Create new token": "Neues Token erstellen",
    "Name, e.g. CI pipeline or taiga-mcp laptop": "Name, z. B. CI-Pipeline oder taiga-mcp Laptop",
    "For": "Für",
    "Permission": "Berechtigung",
    "read only": "nur lesen",
    "read and write": "lesen und schreiben",
    "Valid for (days, max. {max})": "Gültig für (Tage, max. {max})",
    "Current TOTP code": "Aktueller TOTP-Code",
    "Creating a token requires a company login from the last 10 minutes.":
      "Zum Erstellen eines Tokens ist eine Firmenanmeldung aus den letzten 10 Minuten nötig.",
    "Create token": "Token erstellen",
    "Sign in again with company login": "Erneut mit Firmenanmeldung anmelden",
    "New token (shown only now – copy it now):": "Neues Token (nur jetzt sichtbar – jetzt kopieren):",
    "Done": "Fertig",
    "Tokens": "Token",
    "Name": "Name",
    "Expires": "Läuft ab",
    "Last used": "Zuletzt verwendet",
    "Revoke": "Widerrufen",
    "revoked": "widerrufen",
    "expired": "abgelaufen",
    "No tokens yet.": "Noch keine Token.",
  };
  (window.taigaAuthPlugins = window.taigaAuthPlugins || []).push((R) => R.translations("de", DE));

  function TokensDirective($tgHttp, $config, $confirm, $window) {
    function link($scope) {
      const P = window.taigaAuth;
      const api = P.apiBase($config);
      const url = api + "auth-ext/tokens/";
      const tk = ($scope.tk = { form: { scope: "read", expires_in_days: 30 }, canReauth: !!P.capability("reauth") });
      const load = () => $tgHttp.get(url).then((r) => {
        tk.data = r.data;
        if (!tk.form.user_id && r.data.targets.length) {
          tk.form.user_id = r.data.targets[0].id;  // default: yourself (agent accounts selectable)
        }
      });
      tk.create = () => {
        tk.reauth = false;
        $tgHttp.post(url, {
          name: tk.form.name, user_id: tk.form.user_id, scopes: [tk.form.scope],
          expires_in_days: tk.form.expires_in_days, totp_code: tk.form.totp_code,
        }).then((r) => {
          tk.created = r.data; tk.form.name = ""; tk.form.totp_code = ""; load();
        }, (resp) => {
          const d = (resp && resp.data) || {};
          if (JSON.stringify(d).indexOf("reauth_required") >= 0) tk.reauth = true;
          $confirm.notify("light-error", P.errMsg(resp));
        });
      };
      tk.reauthenticate = () => {
        P.capability("reauth")($config, $window, tk.data.idp, "/user-settings/contrib/taiga-auth-tokens");
      };
      tk.revoke = (t) => {
        $tgHttp.post(url + t.id + "/revoke", {}).then(load, (resp) => $confirm.notify("light-error", P.errMsg(resp)));
      };
      load();
    }
    return { restrict: "EA", scope: true, template: TEMPLATE, link: link };
  }

  angular.module("taigaContrib.taigaAuthTokens", [])
    .directive("tgTaigaAuthTokens", ["$tgHttp", "$tgConfig", "$tgConfirm", "$window", TokensDirective]);
})();
