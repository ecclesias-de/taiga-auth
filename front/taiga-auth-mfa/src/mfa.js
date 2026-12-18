/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 *
 * taiga-auth-mfa: login method "password" for the taiga-auth login mask
 * (password -> TOTP or first enrollment -> recovery codes; registration via invitation)
 * and the user settings "Security" (tg-taiga-auth-security).
 */
(function () {
  "use strict";

  function qrSvg(text) {
    /* global qrcode */
    const qr = qrcode(0, "M");
    qr.addData(text);
    qr.make();
    return qr.createSvgTag({ cellSize: 4, margin: 2, scalable: true });
  }

  const STEPS = `
  <form class="taiga-auth-step" ng-if="vm.step == 'password'" ng-submit="vm.password()" novalidate>
    <p class="taiga-auth-title">{{ taT('Password') }}</p>
    <p class="taiga-auth-hint" ng-if="vm.email">{{ vm.email }} · <a href="" ng-click="vm.reset()">{{ taT('change') }}</a></p>
    <input type="text" name="username" ng-model="vm.username" placeholder="{{ taT('Username or email') }}" autocomplete="username" ng-if="!vm.email">
    <input type="password" name="password" ng-model="vm.pw" placeholder="{{ taT('Password') }}" autocomplete="current-password" required autofocus>
    <button type="submit" class="btn-big taiga-auth-primary" ng-disabled="vm.busy">{{ taT('Sign in') }}</button>
    <p class="taiga-auth-hint"><a href="/forgot-password">{{ taT('Forgot password?') }}</a></p>
  </form>

  <form class="taiga-auth-step" ng-if="vm.step == 'verify'" ng-submit="vm.verify()" novalidate>
    <p class="taiga-auth-title">{{ taT('Confirmation code') }}</p>
    <div ng-if="!vm.useRecovery">
      <p class="taiga-auth-hint">{{ taT('Enter the 6-digit code from your authenticator app.') }}</p>
      <input type="text" name="code" ng-model="vm.code" inputmode="numeric" autocomplete="one-time-code" maxlength="8" placeholder="123456" required autofocus>
      <p class="taiga-auth-hint"><a href="" ng-click="vm.useRecovery = true">{{ taT('Use a recovery code') }}</a></p>
    </div>
    <div ng-if="vm.useRecovery">
      <input type="text" name="recovery_code" ng-model="vm.recovery" placeholder="xxxxx-xxxxx" autocomplete="off" required>
      <p class="taiga-auth-hint"><a href="" ng-click="vm.useRecovery = false">{{ taT('Use the authenticator app') }}</a></p>
    </div>
    <button type="submit" class="btn-big taiga-auth-primary" ng-disabled="vm.busy">{{ taT('Confirm') }}</button>
  </form>

  <form class="taiga-auth-step" ng-if="vm.step == 'enroll'" ng-submit="vm.confirmEnroll()" novalidate>
    <p class="taiga-auth-title">{{ taT('Set up two-factor authentication') }}</p>
    <p class="taiga-auth-hint">{{ taT('Scan the QR code with an authenticator app (e.g. FreeOTP, Aegis, Google Authenticator) and enter the displayed code.') }}</p>
    <div class="taiga-auth-qr" ng-bind-html="vm.qr"></div>
    <p class="taiga-auth-hint">{{ taT('Manual entry:') }} <code class="taiga-auth-secret">{{ vm.secret }}</code></p>
    <input type="text" name="code" ng-model="vm.code" inputmode="numeric" autocomplete="one-time-code" maxlength="8" placeholder="123456" required>
    <button type="submit" class="btn-big taiga-auth-primary" ng-disabled="vm.busy">{{ taT('Activate') }}</button>
  </form>

  <div class="taiga-auth-step" ng-if="vm.step == 'codes'">
    <p class="taiga-auth-title">{{ taT('Recovery codes') }}</p>
    <p class="taiga-auth-hint">{{ taT('Keep these codes in a safe place. Each code works once if you lose your device. They are shown only now.') }}</p>
    <ul class="taiga-auth-codes"><li ng-repeat="c in vm.codes"><code>{{ c }}</code></li></ul>
    <button type="button" class="btn-big taiga-auth-primary" ng-click="vm.codesSaved()">{{ taT('I have saved the codes') }}</button>
  </div>

  <form class="taiga-auth-step" ng-if="vm.step == 'register'" ng-submit="vm.register()" novalidate>
    <p class="taiga-auth-title">{{ taT('Create account') }}</p>
    <input type="text" name="username" ng-model="vm.reg.username" placeholder="{{ taT('Username') }}" autocomplete="username" required>
    <input type="text" name="full_name" ng-model="vm.reg.full_name" placeholder="{{ taT('Full name') }}" autocomplete="name" required>
    <input type="password" name="password" ng-model="vm.reg.password" placeholder="{{ taT('Password (at least 12 characters)') }}" autocomplete="new-password" required>
    <input type="password" name="password2" ng-model="vm.reg.password2" placeholder="{{ taT('Repeat password') }}" autocomplete="new-password" required>
    <button type="submit" class="btn-big taiga-auth-primary" ng-disabled="vm.busy">{{ taT('Create account') }}</button>
    <p class="taiga-auth-hint">{{ taT('Already have a Taiga account?') }} <a href="" ng-click="vm.step = 'password'">{{ taT('Sign in') }}</a></p>
  </form>
`;

  const DE = {
    "Password": "Passwort",
    "Username or email": "Benutzername oder E-Mail-Adresse",
    "Forgot password?": "Passwort vergessen?",
    "Confirmation code": "Bestätigungscode",
    "Enter the 6-digit code from your authenticator app.": "Geben Sie den 6-stelligen Code aus Ihrer Authenticator-App ein.",
    "Use a recovery code": "Wiederherstellungscode verwenden",
    "Use the authenticator app": "Authenticator-App verwenden",
    "Confirm": "Bestätigen",
    "Set up two-factor authentication": "Zwei-Faktor-Authentifizierung einrichten",
    "Scan the QR code with an authenticator app (e.g. FreeOTP, Aegis, Google Authenticator) and enter the displayed code.":
      "Scannen Sie den QR-Code mit einer Authenticator-App (z. B. FreeOTP, Aegis, Google Authenticator) und geben Sie den angezeigten Code ein.",
    "Manual entry:": "Manuelle Eingabe:",
    "Activate": "Aktivieren",
    "Recovery codes": "Wiederherstellungscodes",
    "Keep these codes in a safe place. Each code works once if you lose your device. They are shown only now.":
      "Bewahren Sie diese Codes sicher auf. Wenn Sie Ihr Gerät verlieren, funktioniert jeder Code einmal. Sie werden nur jetzt angezeigt.",
    "I have saved the codes": "Ich habe die Codes gespeichert",
    "Create account": "Konto erstellen",
    "Username": "Benutzername",
    "Full name": "Vollständiger Name",
    "Password (at least 12 characters)": "Passwort (mindestens 12 Zeichen)",
    "Repeat password": "Passwort wiederholen",
    "Already have a Taiga account?": "Sie haben schon ein Taiga-Konto?",
    "Sign-in failed.": "Die Anmeldung ist fehlgeschlagen.",
    "Invalid code.": "Ungültiger Code.",
    "The passwords do not match.": "Die Passwörter stimmen nicht überein.",
    // settings "Security"
    "Security": "Sicherheit",
    "You sign in via {idp}. Multi-factor authentication is handled by your identity provider.":
      "Sie melden sich über {idp} an. Die Mehr-Faktor-Authentifizierung übernimmt Ihr Identitätsanbieter.",
    "Two-factor authentication:": "Zwei-Faktor-Authentifizierung:",
    "active": "aktiv",
    "not set up": "nicht eingerichtet",
    "since {date}": "seit {date}",
    "Unused recovery codes:": "Unbenutzte Wiederherstellungscodes:",
    "Generate new recovery codes": "Neue Wiederherstellungscodes erzeugen",
    "Set up device again": "Gerät neu einrichten",
    "Confirm with the current code from your app:": "Bestätigen Sie mit dem aktuellen Code aus Ihrer App:",
    "Cancel": "Abbrechen",
    "Scan the new QR code and enter the code from the new device:": "Scannen Sie den neuen QR-Code und geben Sie den Code des neuen Geräts ein:",
    "New recovery codes (shown only now):": "Neue Wiederherstellungscodes (nur jetzt sichtbar):",
    "New device is active.": "Das neue Gerät ist aktiv.",
  };

  (window.taigaAuthPlugins = window.taigaAuthPlugins || []).push(function (R) {
    R.translations("de", DE);
    R.method("password", {
      steps: STEPS,

      init(ctx) {
        const vm = ctx.vm;
        const { $http, $auth, $sce } = ctx.svc;
        const api = ctx.api;
        let ticket = null;
        vm.reg = {};
        ctx.mfaReset = () => { vm.pw = ""; vm.code = ""; ticket = null; };

        function afterTicket(data) {
          ticket = data.mfa_ticket;
          vm.code = "";
          if (data.next === "verify") { vm.step = "verify"; return; }
          $http.post(api + "auth-ext/mfa/enroll", { mfa_ticket: ticket }).then((r) => {
            vm.secret = r.data.secret;
            vm.qr = $sce.trustAsHtml(qrSvg(r.data.otpauth_uri));
            vm.step = "enroll";
          }, ctx.fail());
        }

        vm.password = () => {
          vm.busy = true;
          $http.post(api + "auth", { type: "local_mfa", username: vm.email || vm.username, password: vm.pw })
            .then((r) => { vm.busy = false; vm.pw = ""; afterTicket(r.data); }, ctx.fail("Sign-in failed."));
        };

        vm.verify = () => {
          vm.busy = true;
          const data = { mfa_ticket: ticket };
          if (vm.useRecovery) data.recovery_code = vm.recovery; else data.code = vm.code;
          if (ctx.invitationToken && !vm.registered) data.invitation_token = ctx.invitationToken;
          $auth.login(data, "local_mfa").then(ctx.done, (resp) => {
            vm.busy = false; vm.code = "";
            if (resp.status === 400 && /expired|abgelaufen/i.test(ctx.errMsg(resp))) vm.reset();
            ctx.notify(ctx.errMsg(resp, ctx.t("Invalid code.")));
          });
        };

        vm.confirmEnroll = () => {
          vm.busy = true;
          const data = { mfa_ticket: ticket, code: vm.code };
          if (ctx.invitationToken && !vm.registered) data.invitation_token = ctx.invitationToken;
          $http.post(api + "auth-ext/mfa/enroll/confirm", data).then((r) => {
            vm.busy = false;
            vm.codes = r.data.recovery_codes;
            vm.pendingAuth = r.data.auth;
            vm.step = "codes";
          }, (resp) => { vm.busy = false; vm.code = ""; ctx.notify(ctx.errMsg(resp, ctx.t("Invalid code."))); });
        };

        vm.codesSaved = () => {
          ctx.finishLogin(vm.pendingAuth);
          vm.pendingAuth = null; vm.codes = null;
          ctx.done();
        };

        vm.register = () => {
          if (vm.reg.password !== vm.reg.password2) { ctx.notify(ctx.t("The passwords do not match.")); return; }
          vm.busy = true;
          $http.post(api + "auth-ext/mfa/register", {
            invitation_token: ctx.invitationToken, username: vm.reg.username,
            full_name: vm.reg.full_name, password: vm.reg.password,
          }).then((r) => { vm.busy = false; vm.reg = {}; vm.registered = true; afterTicket(r.data); }, ctx.fail());
        };
      },

      start(ctx) {
        // invitation for a non-IdP address: create an account (or sign in with an existing one)
        ctx.vm.step = ctx.invitationToken ? "register" : "password";
      },

      reset(ctx) { if (ctx.mfaReset) ctx.mfaReset(); },
    });
  });

  // ------------------------------------------------------------------ settings: security
  const SECURITY_TEMPLATE = `
<section class="taiga-auth-settings">
  <h2>{{ taT('Security') }}</h2>
  <div ng-if="!sec.me"><p>…</p></div>
  <div ng-if="sec.me && !sec.me.local">
    <p>{{ taT('You sign in via {idp}. Multi-factor authentication is handled by your identity provider.', {idp: sec.me.idp || sec.me.mode}) }}</p>
  </div>
  <div ng-if="sec.me && sec.me.local">
    <p>{{ taT('Two-factor authentication:') }} <b ng-if="sec.me.enrolled">{{ taT('active') }}</b><b ng-if="!sec.me.enrolled">{{ taT('not set up') }}</b>
      <span ng-if="sec.me.device"> ({{ taT('since {date}', {date: (sec.me.device.confirmed_at | date:'dd.MM.yyyy')}) }})</span></p>
    <p>{{ taT('Unused recovery codes:') }} <b>{{ sec.me.recovery_codes_left }}</b></p>
    <div ng-if="sec.mode == 'idle'">
      <button class="btn-small" ng-click="sec.mode = 'codes'">{{ taT('Generate new recovery codes') }}</button>
      <button class="btn-small" ng-click="sec.mode = 'device'">{{ taT('Set up device again') }}</button>
    </div>
    <form ng-if="sec.mode == 'codes' || sec.mode == 'device'" ng-submit="sec.confirmCurrent()">
      <p>{{ taT('Confirm with the current code from your app:') }}</p>
      <input type="text" ng-model="sec.code" inputmode="numeric" autocomplete="one-time-code" maxlength="8" placeholder="123456">
      <button class="btn-small" type="submit">{{ taT('Confirm') }}</button> <a href="" ng-click="sec.cancel()">{{ taT('Cancel') }}</a>
    </form>
    <form ng-if="sec.mode == 'enroll'" ng-submit="sec.confirmNew()">
      <p>{{ taT('Scan the new QR code and enter the code from the new device:') }}</p>
      <div class="taiga-auth-qr" ng-bind-html="sec.qr"></div>
      <p>{{ taT('Manual entry:') }} <code class="taiga-auth-secret">{{ sec.secret }}</code></p>
      <input type="text" ng-model="sec.code" inputmode="numeric" maxlength="8" placeholder="123456">
      <button class="btn-small" type="submit">{{ taT('Activate') }}</button> <a href="" ng-click="sec.cancel()">{{ taT('Cancel') }}</a>
    </form>
    <div ng-if="sec.codes">
      <p>{{ taT('New recovery codes (shown only now):') }}</p>
      <ul class="taiga-auth-codes"><li ng-repeat="c in sec.codes"><code>{{ c }}</code></li></ul>
    </div>
  </div>
</section>`;

  function SecurityDirective($tgHttp, $config, $confirm, $sce) {
    function link($scope) {
      const R = window.taigaAuth;
      const api = R.apiBase($config) + "auth-ext/mfa/";
      const sec = ($scope.sec = { mode: "idle" });
      const load = () => $tgHttp.get(api + "me").then((r) => { sec.me = r.data; });
      const fail = (resp) => $confirm.notify("light-error", R.errMsg(resp));
      sec.cancel = () => { sec.mode = "idle"; sec.code = ""; };
      sec.confirmCurrent = () => {
        const target = sec.mode;
        $tgHttp.post(api + (target === "codes" ? "me/recovery-codes" : "me/device"), { code: sec.code }).then((r) => {
          sec.code = "";
          if (target === "codes") { sec.codes = r.data.recovery_codes; sec.mode = "idle"; load(); }
          else { sec.secret = r.data.secret; sec.qr = $sce.trustAsHtml(qrSvg(r.data.otpauth_uri)); sec.mode = "enroll"; }
        }, fail);
      };
      sec.confirmNew = () => {
        $tgHttp.post(api + "me/device/confirm", { code: sec.code }).then(() => {
          sec.code = ""; sec.mode = "idle"; $confirm.notify("success", R.t("New device is active.")); load();
        }, fail);
      };
      load();
    }
    return { restrict: "EA", scope: true, template: SECURITY_TEMPLATE, link: link };
  }

  angular.module("taigaContrib.taigaAuthMfa", [])
    .directive("tgTaigaAuthSecurity", ["$tgHttp", "$tgConfig", "$tgConfirm", "$sce", SecurityDirective]);
})();
