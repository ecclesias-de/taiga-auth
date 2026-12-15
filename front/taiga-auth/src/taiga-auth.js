/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 *
 * taiga-auth frontend plugin (Angular 1, ES2015, no build).
 *   tg-taiga-auth-login     login / invitation: email -> IdP (OIDC) or password + TOTP
 *   tg-taiga-auth-security  user settings "Security" (MFA status, recovery codes, re-enrollment)
 *   tg-taiga-auth-tokens    user settings "Access tokens" (agent tokens)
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

  // OIDC codes already processed (the directive can be linked several times during the return)
  const handledOidc = new Set();

  function apiBase($config) {
    const api = $config.get("api");
    return api.endsWith("/") ? api : api + "/";
  }

  function errMsg(resp, fallback) {
    const d = (resp && resp.data) || {};
    return d._error_message || d.detail || fallback || "Something went wrong.";
  }

  function qrSvg(text) {
    /* global qrcode */
    const qr = qrcode(0, "M");
    qr.addData(text);
    qr.make();
    return qr.createSvgTag({ cellSize: 4, margin: 2, scalable: true });
  }

  function finishLogin($auth, $model, $rootScope, data) {
    $auth.setToken(data.auth_token);
    $auth.setRefreshToken(data.refresh);
    const user = $model.make_model("users", data);
    $auth.setUser(user);
    $rootScope.$broadcast("auth:login", user);
    return user;
  }

  // ------------------------------------------------------------------ login
  const LOGIN_TEMPLATE = `
<div class="taiga-auth" ng-cloak>
  <p class="taiga-auth-error" role="alert" ng-if="vm.error">{{ vm.error }}</p>
  <div class="taiga-auth-step" ng-if="vm.step == 'loading'"><p>…</p></div>

  <form class="taiga-auth-step" ng-if="vm.step == 'email'" ng-submit="vm.discover()" novalidate>
    <p class="taiga-auth-title">Sign in</p>
    <input type="email" name="email" ng-model="vm.email" placeholder="Email address" autocomplete="username" required autofocus>
    <button type="submit" class="btn-big taiga-auth-primary" ng-disabled="vm.busy">Continue</button>
  </form>

  <div class="taiga-auth-step" ng-if="vm.step == 'idp'">
    <p class="taiga-auth-title">Accept invitation</p>
    <p>Your organization uses <b>{{ vm.idp.label }}</b>.</p>
    <button type="button" class="btn-big taiga-auth-primary" ng-click="vm.startIdp()" ng-disabled="vm.busy">Continue with {{ vm.idp.label }}</button>
  </div>

  <form class="taiga-auth-step" ng-if="vm.step == 'password'" ng-submit="vm.password()" novalidate>
    <p class="taiga-auth-title">Password</p>
    <p class="taiga-auth-hint" ng-if="vm.email">{{ vm.email }} · <a href="" ng-click="vm.reset()">change</a></p>
    <input type="text" name="username" ng-model="vm.username" placeholder="Username or email" autocomplete="username" ng-if="!vm.email">
    <input type="password" name="password" ng-model="vm.pw" placeholder="Password" autocomplete="current-password" required autofocus>
    <button type="submit" class="btn-big taiga-auth-primary" ng-disabled="vm.busy">Sign in</button>
    <p class="taiga-auth-hint"><a href="/forgot-password">Forgot password?</a></p>
  </form>

  <form class="taiga-auth-step" ng-if="vm.step == 'verify'" ng-submit="vm.verify()" novalidate>
    <p class="taiga-auth-title">Confirmation code</p>
    <div ng-if="!vm.useRecovery">
      <p class="taiga-auth-hint">Enter the 6-digit code from your authenticator app.</p>
      <input type="text" name="code" ng-model="vm.code" inputmode="numeric" autocomplete="one-time-code" maxlength="8" placeholder="123456" required autofocus>
      <p class="taiga-auth-hint"><a href="" ng-click="vm.useRecovery = true">Use a recovery code</a></p>
    </div>
    <div ng-if="vm.useRecovery">
      <input type="text" name="recovery_code" ng-model="vm.recovery" placeholder="xxxxx-xxxxx" autocomplete="off" required>
      <p class="taiga-auth-hint"><a href="" ng-click="vm.useRecovery = false">Use the authenticator app</a></p>
    </div>
    <button type="submit" class="btn-big taiga-auth-primary" ng-disabled="vm.busy">Confirm</button>
  </form>

  <form class="taiga-auth-step" ng-if="vm.step == 'enroll'" ng-submit="vm.confirmEnroll()" novalidate>
    <p class="taiga-auth-title">Set up two-factor authentication</p>
    <p class="taiga-auth-hint">Scan the QR code with an authenticator app (e.g. FreeOTP, Aegis, Google Authenticator) and enter the displayed code.</p>
    <div class="taiga-auth-qr" ng-bind-html="vm.qr"></div>
    <p class="taiga-auth-hint">Manual entry: <code class="taiga-auth-secret">{{ vm.secret }}</code></p>
    <input type="text" name="code" ng-model="vm.code" inputmode="numeric" autocomplete="one-time-code" maxlength="8" placeholder="123456" required>
    <button type="submit" class="btn-big taiga-auth-primary" ng-disabled="vm.busy">Activate</button>
  </form>

  <div class="taiga-auth-step" ng-if="vm.step == 'codes'">
    <p class="taiga-auth-title">Recovery codes</p>
    <p class="taiga-auth-hint">Keep these codes in a safe place. Each code works once if you lose your device. They are shown <b>only now</b>.</p>
    <ul class="taiga-auth-codes"><li ng-repeat="c in vm.codes"><code>{{ c }}</code></li></ul>
    <button type="button" class="btn-big taiga-auth-primary" ng-click="vm.codesSaved()">I have saved the codes</button>
  </div>

  <form class="taiga-auth-step" ng-if="vm.step == 'register'" ng-submit="vm.register()" novalidate>
    <p class="taiga-auth-title">Create account</p>
    <input type="text" name="username" ng-model="vm.reg.username" placeholder="Username" autocomplete="username" required>
    <input type="text" name="full_name" ng-model="vm.reg.full_name" placeholder="Full name" autocomplete="name" required>
    <input type="password" name="password" ng-model="vm.reg.password" placeholder="Password (at least 12 characters)" autocomplete="new-password" required>
    <input type="password" name="password2" ng-model="vm.reg.password2" placeholder="Repeat password" autocomplete="new-password" required>
    <button type="submit" class="btn-big taiga-auth-primary" ng-disabled="vm.busy">Create account</button>
    <p class="taiga-auth-hint">Already have a Taiga account? <a href="" ng-click="vm.step = 'password'">Sign in</a></p>
  </form>
</div>`;

  function LoginDirective($http, $config, $auth, $model, $rootScope, $location, $routeParams, $navUrls,
                          $confirm, $events, $window, $sce, $compile) {
    function link($scope, $el) {
      // On the invitation page the plugin slot sits INSIDE Taiga's form.login-form.
      // Nested forms would trigger Taiga's submit handler -> move the element out.
      const outerForm = $el[0].parentNode && $el[0].parentNode.closest("form");
      if (outerForm) {
        outerForm.parentNode.insertBefore($el[0], outerForm);
        $el[0].classList.add("taiga-auth-moved");
      }
      // Insert the template only after moving it: innerHTML inside a <form> would make the HTML
      // parser drop our nested <form ng-if> tags (and with them the ng-ifs).
      $el.html(LOGIN_TEMPLATE);
      $compile($el.contents())($scope);
      // Taiga's tg-login listens for every submit in its container (and would send type=normal)
      $el[0].addEventListener("submit", (e) => e.stopPropagation());
      const api = apiBase($config);
      const vm = ($scope.vm = { step: "loading", busy: false, email: "", reg: {} });
      const invitationToken = $routeParams.token && $location.path().indexOf("/invitation/") === 0
        ? $routeParams.token : null;
      let ticket = null;

      const notify = (msg) => $confirm.notify("light-error", msg);
      const fail = (fallback) => (resp) => { vm.busy = false; notify(errMsg(resp, fallback)); };

      const abs = (u) => (u && u.charAt(0) !== "/" ? "/" + u : u);  // $navUrls returns "project/x"
      function nextUrl() {
        if (invitationToken && $scope.invitation && $scope.invitation.project_slug) {
          return abs($navUrls.resolve("project", { project: $scope.invitation.project_slug }));
        }
        const next = $routeParams.next;
        if (next && next !== $navUrls.resolve("login") && next.charAt(0) === "/" && next.charAt(1) !== "/") {
          return next;
        }
        return abs($navUrls.resolve("home"));
      }

      function done() {
        vm.busy = false;
        $events.setupConnection();
        // path, search and hash in one step (replace: the OIDC code must not end up in the history)
        $location.search({});
        $location.hash(null);
        $location.path(nextUrl());
        $location.replace();
      }

      vm.reset = () => { vm.step = "email"; vm.pw = ""; vm.code = ""; ticket = null; };

      vm.discover = () => {
        vm.error = null;
        if (!vm.email || vm.email.indexOf("@") < 1) { notify("Please enter your email address."); return; }
        vm.busy = true;
        $http.post(api + "auth-ext/oidc/discover", { email: vm.email }).then((r) => {
          vm.busy = false;
          if (r.data && r.data.idp) { vm.idp = { slug: r.data.idp, label: r.data.label }; vm.startIdp(); }
          else { vm.step = "password"; }
        }, (resp) => {
          vm.busy = false;
          if (resp.status === 404) { vm.step = "password"; return; } // oidcmulti not installed
          notify(errMsg(resp));
        });
      };

      vm.startIdp = () => {
        vm.busy = true;
        let url = api + "auth-ext/oidc/" + encodeURIComponent(vm.idp.slug) + "/start?next=" +
          encodeURIComponent(nextUrl());
        if (invitationToken) url += "&invitation_token=" + encodeURIComponent(invitationToken);
        $window.location.href = url;
      };

      function afterTicket(data) {
        ticket = data.mfa_ticket;
        vm.code = "";
        if (data.next === "verify") { vm.step = "verify"; return; }
        $http.post(api + "auth-ext/mfa/enroll", { mfa_ticket: ticket }).then((r) => {
          vm.secret = r.data.secret;
          vm.qr = $sce.trustAsHtml(qrSvg(r.data.otpauth_uri));
          vm.step = "enroll";
        }, fail());
      }

      vm.password = () => {
        vm.busy = true;
        $http.post(api + "auth", { type: "local_mfa", username: vm.email || vm.username, password: vm.pw })
          .then((r) => { vm.busy = false; vm.pw = ""; afterTicket(r.data); }, fail("Sign-in failed."));
      };

      vm.verify = () => {
        vm.busy = true;
        const data = { mfa_ticket: ticket };
        if (vm.useRecovery) data.recovery_code = vm.recovery; else data.code = vm.code;
        if (invitationToken && !vm.registered) data.invitation_token = invitationToken;
        $auth.login(data, "local_mfa").then(done, (resp) => {
          vm.busy = false; vm.code = "";
          if (resp.status === 400 && /expired|abgelaufen/i.test(errMsg(resp))) vm.reset();
          notify(errMsg(resp, "Invalid code."));
        });
      };

      vm.confirmEnroll = () => {
        vm.busy = true;
        const data = { mfa_ticket: ticket, code: vm.code };
        if (invitationToken && !vm.registered) data.invitation_token = invitationToken;
        $http.post(api + "auth-ext/mfa/enroll/confirm", data).then((r) => {
          vm.busy = false;
          vm.codes = r.data.recovery_codes;
          vm.pendingAuth = r.data.auth;
          vm.step = "codes";
        }, (resp) => { vm.busy = false; vm.code = ""; notify(errMsg(resp, "Invalid code.")); });
      };

      vm.codesSaved = () => {
        finishLogin($auth, $model, $rootScope, vm.pendingAuth);
        vm.pendingAuth = null; vm.codes = null;
        done();
      };

      vm.register = () => {
        if (vm.reg.password !== vm.reg.password2) { notify("The passwords do not match."); return; }
        vm.busy = true;
        $http.post(api + "auth-ext/mfa/register", {
          invitation_token: invitationToken, username: vm.reg.username,
          full_name: vm.reg.full_name, password: vm.reg.password,
        }).then((r) => { vm.busy = false; vm.reg = {}; vm.registered = true; afterTicket(r.data); }, fail());
      };

      // --- start -----------------------------------------------------------
      function handleOidcReturn() {
        const hash = ($location.hash() || ($window.location.hash || "").replace(/^#/, ""));
        const params = new URLSearchParams(hash);
        if (!params.has("oidc_code") && !params.has("oidc_error")) return false;
        // Do NOT change the URL before the exchange: a hash-only change via $location triggers a
        // full reload in Taiga's routing (aborts the request). done() clears the hash.
        const key = params.get("oidc_code") || params.get("oidc_error");
        if (handledOidc.has(key)) { vm.step = "loading"; return true; }
        handledOidc.add(key);
        if (params.has("oidc_error")) {
          // leave the hash alone (a hash-only change reloads the page, the message would be lost)
          vm.step = "email";
          vm.error = OIDC_ERRORS[params.get("oidc_error")] || OIDC_ERRORS.denied;
          notify(vm.error);
          return true;
        }
        vm.step = "loading";
        $auth.login({ code: params.get("oidc_code") }, "oidc").then(done, (resp) => {
          vm.step = "email";
          vm.error = errMsg(resp, OIDC_ERRORS.expired);
          notify(vm.error);
        });
        return true;
      }

      if (handleOidcReturn()) return;
      if (invitationToken) {
        $http.get(api + "auth-ext/core/invitation/" + encodeURIComponent(invitationToken)).then((r) => {
          if (r.data.method === "idp") { vm.idp = { slug: r.data.idp, label: r.data.label }; vm.step = "idp"; }
          else { vm.step = "register"; }
        }, () => { vm.step = "email"; });
      } else {
        vm.step = "email";
      }
    }
    return { restrict: "EA", scope: true, link: link };
  }

  // ------------------------------------------------------------------ settings: security
  const SECURITY_TEMPLATE = `
<section class="taiga-auth-settings">
  <h2>Security</h2>
  <div ng-if="!sec.me"><p>…</p></div>
  <div ng-if="sec.me && !sec.me.local">
    <p>You sign in via <b>{{ sec.me.idp || sec.me.mode }}</b>. Multi-factor authentication is handled by your identity provider.</p>
  </div>
  <div ng-if="sec.me && sec.me.local">
    <p>Two-factor authentication: <b ng-if="sec.me.enrolled">active</b><b ng-if="!sec.me.enrolled">not set up</b>
      <span ng-if="sec.me.device"> (since {{ sec.me.device.confirmed_at | date:'dd.MM.yyyy' }})</span></p>
    <p>Unused recovery codes: <b>{{ sec.me.recovery_codes_left }}</b></p>
    <div ng-if="sec.mode == 'idle'">
      <button class="btn-small" ng-click="sec.mode = 'codes'">Generate new recovery codes</button>
      <button class="btn-small" ng-click="sec.mode = 'device'">Set up device again</button>
    </div>
    <form ng-if="sec.mode == 'codes' || sec.mode == 'device'" ng-submit="sec.confirmCurrent()">
      <p>Confirm with the current code from your app:</p>
      <input type="text" ng-model="sec.code" inputmode="numeric" autocomplete="one-time-code" maxlength="8" placeholder="123456">
      <button class="btn-small" type="submit">Confirm</button> <a href="" ng-click="sec.cancel()">Cancel</a>
    </form>
    <form ng-if="sec.mode == 'enroll'" ng-submit="sec.confirmNew()">
      <p>Scan the new QR code and enter the code from the new device:</p>
      <div class="taiga-auth-qr" ng-bind-html="sec.qr"></div>
      <p>Manual entry: <code class="taiga-auth-secret">{{ sec.secret }}</code></p>
      <input type="text" ng-model="sec.code" inputmode="numeric" maxlength="8" placeholder="123456">
      <button class="btn-small" type="submit">Activate</button> <a href="" ng-click="sec.cancel()">Cancel</a>
    </form>
    <div ng-if="sec.codes">
      <p>New recovery codes (shown only now):</p>
      <ul class="taiga-auth-codes"><li ng-repeat="c in sec.codes"><code>{{ c }}</code></li></ul>
    </div>
  </div>
</section>`;

  function SecurityDirective($tgHttp, $config, $confirm, $sce) {
    function link($scope) {
      const api = apiBase($config) + "auth-ext/mfa/";
      const sec = ($scope.sec = { mode: "idle" });
      const load = () => $tgHttp.get(api + "me").then((r) => { sec.me = r.data; });
      const fail = (resp) => $confirm.notify("light-error", errMsg(resp));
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
          sec.code = ""; sec.mode = "idle"; $confirm.notify("success", "New device is active."); load();
        }, fail);
      };
      load();
    }
    return { restrict: "EA", scope: true, template: SECURITY_TEMPLATE, link: link };
  }

  const module = angular.module("taigaContrib.taigaAuth", []);
  module.directive("tgTaigaAuthLogin", ["$http", "$tgConfig", "$tgAuth", "$tgModel", "$rootScope", "$tgLocation",
    "$routeParams", "$tgNavUrls", "$tgConfirm", "$tgEvents", "$window", "$sce", "$compile", LoginDirective]);
  module.directive("tgTaigaAuthSecurity", ["$tgHttp", "$tgConfig", "$tgConfirm", "$sce", SecurityDirective]);

  // shared helpers for further parts (tokens.js)
  window.taigaAuthPlugin = { apiBase: apiBase, errMsg: errMsg, module: module };
})();
