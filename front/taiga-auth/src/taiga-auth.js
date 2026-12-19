/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 *
 * taiga-auth core frontend (Angular 1, ES2015, no build).
 *
 * Owns the login mask (tg-taiga-auth-login) and a registry that the method plugins hook into:
 *   taiga-auth-mfa     method "password" (password + TOTP, enrollment, registration via invitation)
 *   taiga-auth-oidc    method "idp" (redirect to the IdP, return handling)
 *   taiga-auth-tokens  user settings "Access tokens" (uses the capability "reauth" if present)
 *
 * The backend decides the method per email (POST auth-ext/core/discover, GET
 * auth-ext/core/invitation/<token>): {"method": "idp"|"password"|"none", ...}. The core
 * dispatches the answer to the plugin that registered this method.
 *
 * Plugin API (load order does not matter: Taiga loads all plugin scripts in parallel
 * before the Angular bootstrap):
 *
 *   (window.taigaAuthPlugins = window.taigaAuthPlugins || []).push(function (R) {
 *     R.method("password", {
 *       steps: "<form ng-if=\"vm.step == 'password'\">…</form>",  // HTML, inserted into the mask
 *       init(ctx) {},                       // per mask: add vm.* functions
 *       handleReturn(ctx) { return false; }, // e.g. OAuth return in the URL; true = handled
 *       start(ctx, info) {},                // backend answered {"method": "password", ...}
 *       reset(ctx) {},                      // user clicked "change" (back to the email step)
 *     });
 *     R.provide("reauth", fn);              // capabilities for other plugins
 *     R.translations("de", {"Password": "Passwort"});  // UI texts; the English text is the key
 *   });
 *
 * Translations: the language is Taiga's current one ($translate: user profile, before the login
 * the default language). Templates use {{ taT('English text', {param: value}) }}, JS R.t(...).
 * Missing languages/texts fall back to English.
 */
(function () {
  "use strict";

  function apiBase($config) {
    const api = $config.get("api");
    return api.endsWith("/") ? api : api + "/";
  }

  function errMsg(resp, fallback) {
    const d = (resp && resp.data) || {};
    return d._error_message || d.detail || fallback || R.t("Something went wrong.");
  }

  function finishLogin($auth, $model, $rootScope, data) {
    $auth.setToken(data.auth_token);
    $auth.setRefreshToken(data.refresh);
    const user = $model.make_model("users", data);
    $auth.setUser(user);
    $rootScope.$broadcast("auth:login", user);
    return user;
  }

  // ------------------------------------------------------------------ registry
  const R = {
    _methods: {},
    _order: [],
    _caps: {},
    method(name, def) {
      if (!this._methods[name]) this._order.push(name);
      this._methods[name] = def;
    },
    methods() { return this._order.slice(); },
    provide(name, value) { this._caps[name] = value; },
    capability(name) { return this._caps[name] || null; },
    apiBase, errMsg, finishLogin,

    // --- translations
    _tr: {},
    _lang: () => "en",
    translations(lang, table) { this._tr[lang] = Object.assign(this._tr[lang] || {}, table); },
    lang() { return String(this._lang() || "en").toLowerCase(); },
    t(text, params) {
      const lang = this.lang();
      const table = this._tr[lang] || this._tr[lang.split("-")[0]] || {};
      let out = table[text] || text;
      if (params) out = out.replace(/\{(\w+)\}/g, (m, k) => (params[k] != null ? params[k] : m));
      return out;
    },
  };

  const queued = window.taigaAuthPlugins || [];
  window.taigaAuthPlugins = { push: (fn) => fn(R) };  // plugins loaded after the core register directly
  window.taigaAuth = R;
  queued.forEach((fn) => fn(R));

  const NO_METHOD = "There is no sign-in method for this address. Please contact the Taiga administration.";
  const NO_METHOD_INVITATION = "This invitation cannot be accepted with the sign-in methods available here. " +
    "Please contact the Taiga administration.";

  R.translations("de", {
    "Sign in": "Anmelden",
    "Email address": "E-Mail-Adresse",
    "Continue": "Weiter",
    "change": "ändern",
    "Sign in with password": "Mit Passwort anmelden",
    "Please enter your email address.": "Bitte geben Sie Ihre E-Mail-Adresse ein.",
    "Something went wrong.": "Etwas ist schiefgelaufen.",
    [NO_METHOD]: "Für diese Adresse gibt es keine Anmeldemethode. Bitte wenden Sie sich an die Taiga-Administration.",
    [NO_METHOD_INVITATION]: "Diese Einladung kann mit den hier verfügbaren Anmeldemethoden nicht angenommen werden. " +
      "Bitte wenden Sie sich an die Taiga-Administration.",
  });

  // ------------------------------------------------------------------ login mask
  const SHELL_START = `
<div class="taiga-auth" ng-cloak>
  <p class="taiga-auth-error" role="alert" ng-if="vm.error">{{ vm.error }}</p>
  <div class="taiga-auth-step" ng-if="vm.step == 'loading'"><p>…</p></div>

  <form class="taiga-auth-step" ng-if="vm.step == 'email'" ng-submit="vm.discover()" novalidate>
    <p class="taiga-auth-title">{{ taT('Sign in') }}</p>
    <input type="email" name="email" ng-model="vm.email" placeholder="{{ taT('Email address') }}" autocomplete="username" required autofocus>
    <button type="submit" class="btn-big taiga-auth-primary" ng-disabled="vm.busy">{{ taT('Continue') }}</button>
    <p class="taiga-auth-alt" ng-if="vm.altPassword"><a href="" ng-click="vm.passwordLogin()">{{ taT('Sign in with password') }}</a></p>
  </form>
`;
  const SHELL_END = `</div>`;

  function template() {
    return SHELL_START + R.methods().map((m) => R._methods[m].steps || "").join("\n") + SHELL_END;
  }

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
      $el.html(template());
      $compile($el.contents())($scope);
      // Taiga's tg-login listens for every submit in its container (and would send type=normal)
      $el[0].addEventListener("submit", (e) => e.stopPropagation());

      const api = apiBase($config);
      // $http sends the default language of conf.json: send the current one (backend messages)
      const withLang = (cfg) => Object.assign({}, cfg,
        { headers: Object.assign({ "Accept-Language": R.lang() }, (cfg && cfg.headers) || {}) });
      const http = {
        get: (url, cfg) => $http.get(url, withLang(cfg)),
        post: (url, data, cfg) => $http.post(url, data, withLang(cfg)),
      };
      const vm = ($scope.vm = { step: "loading", busy: false, email: "" });
      const invitationToken = $routeParams.token && $location.path().indexOf("/invitation/") === 0
        ? $routeParams.token : null;

      const notify = (msg) => $confirm.notify("light-error", msg);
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
        // path, search and hash in one step (replace: an OAuth code must not end up in the history)
        $location.search({});
        $location.hash(null);
        $location.path(nextUrl());
        $location.replace();
      }

      const ctx = {
        vm, scope: $scope, api, invitationToken,
        t: (text, params) => R.t(text, params),
        svc: { $http: http, $auth, $model, $rootScope, $location, $window, $sce, $confirm, $config },
        notify,
        errMsg,
        fail: (fallback) => (resp) => { vm.busy = false; notify(errMsg(resp, fallback && R.t(fallback))); },
        nextUrl,
        done,
        finishLogin: (data) => finishLogin($auth, $model, $rootScope, data),
      };

      function dispatch(info, fromInvitation) {
        const m = info && R._methods[info.method];
        vm.busy = false;
        if (m && m.start) { m.start(ctx, info); return; }
        vm.step = "email";
        vm.error = R.t(fromInvitation ? NO_METHOD_INVITATION : NO_METHOD);
      }

      vm.reset = () => {
        vm.step = "email"; vm.error = null; vm.busy = false;
        R.methods().forEach((name) => { const m = R._methods[name]; if (m.reset) m.reset(ctx); });
      };

      // Small link "Sign in with password" (IdP addresses are sent to the IdP; IdP accounts with
      // allow_local sign in locally this way). Shown for every address: the backend decides.
      vm.altPassword = !!R._methods.password && !invitationToken;
      vm.passwordLogin = () => {
        vm.error = null;
        R._methods.password.start(ctx, { method: "password" });
      };

      vm.discover = () => {
        vm.error = null;
        if (!vm.email || vm.email.indexOf("@") < 1) { notify(R.t("Please enter your email address.")); return; }
        vm.busy = true;
        http.post(api + "auth-ext/core/discover", { email: vm.email })
          .then((r) => dispatch(r.data, false), ctx.fail());
      };

      R.methods().forEach((name) => { const m = R._methods[name]; if (m.init) m.init(ctx); });

      // --- start ---------------------------------------------------------
      for (const name of R.methods()) {
        const m = R._methods[name];
        if (m.handleReturn && m.handleReturn(ctx)) return;
      }
      if (invitationToken) {
        http.get(api + "auth-ext/core/invitation/" + encodeURIComponent(invitationToken))
          .then((r) => dispatch(r.data, true), () => { vm.step = "email"; });
      } else {
        vm.step = "email";
      }
    }
    return { restrict: "EA", scope: true, link: link };
  }

  const module = angular.module("taigaContrib.taigaAuth", []);
  module.run(["$rootScope", "$translate", function ($rootScope, $translate) {
    R._lang = () => $translate.use() || $translate.preferredLanguage();
    $rootScope.taT = (text, params) => R.t(text, params);
    // menu entries of the user settings ("Security", "Access tokens") in the current language
    (window.taigaContribPlugins || []).forEach((p) => {
      if (!p || !String(p.slug || "").startsWith("taiga-auth")) return;
      const name = p.name;
      Object.defineProperty(p, "name", { get: () => R.t(name), configurable: true, enumerable: true });
    });
  }]);
  module.directive("tgTaigaAuthLogin", ["$http", "$tgConfig", "$tgAuth", "$tgModel", "$rootScope", "$tgLocation",
    "$routeParams", "$tgNavUrls", "$tgConfirm", "$tgEvents", "$window", "$sce", "$compile", LoginDirective]);
})();
