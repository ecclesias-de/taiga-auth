/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 *
 * taiga-auth-tokens:
 *  - user settings "Access tokens" (tg-taiga-auth-tokens): API tokens for scripts, integrations and
 *    agents, and the user's agents (agent accounts "Name (Agent: x)") if agents are enabled.
 *    A token acts as you, as one of your agents, or as both (header X-Taiga-Actor: human | agent).
 *    Fresh proof: TOTP (local accounts, needs taiga-auth-mfa in the backend) or a fresh IdP login via
 *    the capability "reauth" (provided by taiga-auth-oidc).
 *  - project admin "Agents" (tg-taiga-auth-project-agents): default agent role, agents of the
 *    project members and their state (member / suspended / excluded).
 */
(function () {
  "use strict";

  const TEMPLATE = `
<section class="taiga-auth-settings taiga-auth-tokens">
  <h2>{{ taT('Access tokens') }}</h2>
  <p class="taiga-auth-hint">{{ taT('Access tokens let scripts, integrations and agents (e.g. taiga-mcp) use the Taiga API on your behalf. Limit them to what they need and revoke them when they are no longer used.') }}</p>

  <div ng-if="tk.data.agents" class="taiga-auth-agents">
    <h3>{{ taT('Your agents') }}</h3>
    <p class="taiga-auth-hint">{{ taT('An agent is a separate account "{name} (Agent: …)". It joins your projects automatically with the agent role of the project and never gets more rights than you. Changes made by it are shown under its name.', {name: tk.me}) }}</p>
    <table ng-if="tk.data.twins.length">
      <tr><th>{{ taT('Agent') }}</th><th>{{ taT('Projects') }}</th><th>{{ taT('Mails') }}</th><th></th></tr>
      <tr ng-repeat="a in tk.data.twins" class="taiga-auth-agent">
        <td><img class="taiga-auth-avatar" ng-src="{{ a.photo }}" ng-if="a.photo" alt="">{{ a.full_name }}<br><code>{{ a.username }}</code></td>
        <td><span ng-repeat="p in a.projects" class="taiga-auth-state taiga-auth-state-{{ p.state }}" title="{{ tk.stateText(p.state) }}">{{ p.name }}<span ng-if="p.state != 'member'"> ({{ tk.stateText(p.state) }})</span></span>
            <span ng-if="!a.projects.length">–</span></td>
        <td>
          <select ng-model="a.mail_mode" ng-change="tk.mailChanged(a)" name="mail_mode">
            <option value="">{{ taT('Default ({mode})', {mode: tk.mailText(tk.data.mail_default)}) }}</option>
            <option value="off">{{ taT('no mails') }}</option>
            <option value="owner">{{ taT('to me (plus address)') }}</option>
            <option value="custom">{{ taT('own address') }}</option>
          </select>
          <div ng-if="a.mail_mode == 'custom'" class="taiga-auth-inline">
            <input type="email" ng-model="a.email" name="email" placeholder="{{ taT('Email address') }}">
            <button class="btn-small" type="button" ng-click="tk.saveMail(a)">{{ taT('Save') }}</button>
          </div>
          <span class="taiga-auth-hint" ng-if="a.mail_mode != 'custom' && a.effective_mail_mode != 'off'">{{ a.email }}</span>
          <details class="taiga-auth-details">
            <summary>{{ taT('Gateway identifier') }}</summary>
            <p class="taiga-auth-hint">{{ taT('Agent identifier in tokens from the agent gateway (act.sub). Empty: assigned automatically.') }}</p>
            <div class="taiga-auth-inline">
              <input type="text" ng-model="a.act_id" name="act_id">
              <button class="btn-small" type="button" ng-click="tk.saveActId(a)">{{ taT('Save') }}</button>
            </div>
          </details>
        </td>
        <td><button class="btn-small" type="button" ng-click="tk.removeAgent(a)">{{ taT('Remove') }}</button></td>
      </tr>
    </table>
    <p ng-if="!tk.data.twins.length">{{ taT('No agents yet.') }}</p>
    <form ng-submit="tk.addAgent()" class="taiga-auth-inline" ng-if="tk.data.twins.length < tk.data.max_twins">
      <input type="text" name="agent_name" ng-model="tk.agentName" placeholder="{{ taT('Short name, e.g. ci or assistant') }}" pattern="[a-z0-9][a-z0-9-]{0,29}">
      <button class="btn-small" type="submit">{{ taT('Add agent') }}</button>
    </form>
  </div>

  <form ng-submit="tk.create()" ng-if="tk.data" class="taiga-auth-step">
    <h3>{{ taT('Create new token') }}</h3>
    <input type="text" name="name" ng-model="tk.form.name" placeholder="{{ taT('Name, e.g. CI pipeline or taiga-mcp laptop') }}" required>
    <label ng-if="tk.agentTokens()">{{ taT('Acts as') }} <select name="act_as" ng-model="tk.form.act_as">
      <option value="human">{{ taT('me') }}</option>
      <option value="agent">{{ taT('an agent') }}</option>
      <option value="both">{{ taT('me or an agent (X-Taiga-Actor header)') }}</option></select>
      <button type="button" class="taiga-auth-info" ng-click="tk.showHelp = !tk.showHelp" aria-expanded="{{ !!tk.showHelp }}" title="{{ taT('Which one?') }}">?</button></label>
    <div class="taiga-auth-help" ng-if="tk.agentTokens() && tk.showHelp">
      <p><b>{{ taT('Me:') }}</b> {{ taT('for scripts and fixed processes that work on your behalf.') }}</p>
      <p><b>{{ taT('An agent:') }}</b> {{ taT('for AI agents. Entries appear under your agent. Choose this for every token used by an agent or an MCP server.') }}</p>
      <p><b>{{ taT('Me or an agent:') }}</b> {{ taT('only for components you trust to decide correctly themselves, e.g. a workflow step that enters a reviewed text as you after your approval. Without the X-Taiga-Actor header such a token acts as the agent.') }}</p>
    </div>
    <label ng-if="tk.agentTokens() && tk.form.act_as != 'human'">{{ taT('Agent') }} <select name="twin_id" ng-model="tk.form.twin_id">
      <option ng-repeat="a in tk.data.twins" value="{{ a.id }}">{{ a.full_name }}</option>
      <option value="new">{{ taT('new agent …') }}</option></select>
      <input type="text" name="new_twin_name" ng-if="tk.form.twin_id == 'new'" ng-model="tk.form.new_twin_name" placeholder="{{ taT('Short name, e.g. ci or assistant') }}"></label>
    <label>{{ taT('Permission') }} <select name="scope" ng-model="tk.form.scope">
      <option value="read">{{ taT('read only') }}</option><option value="write">{{ taT('read and write') }}</option></select></label>
    <label>{{ taT('Valid for (days, max. {max})', {max: tk.maxDays()}) }}
      <input type="number" name="expires_in_days" ng-model="tk.form.expires_in_days" min="1" max="{{ tk.maxDays() }}"></label>
    <input type="text" name="totp_code" ng-if="tk.data.mode == 'local_mfa'" ng-model="tk.form.totp_code"
           inputmode="numeric" maxlength="8" placeholder="{{ taT('Current TOTP code') }}" autocomplete="one-time-code">
    <p class="taiga-auth-hint" ng-if="tk.data.mode == 'idp'">{{ taT('Creating a token requires a company login from the last 10 minutes.') }}</p>
    <p class="taiga-auth-hint" ng-if="tk.form.act_as != 'human'">{{ taT('Agent requests are only accepted from the agent gateway.') }}</p>
    <button class="btn-small" type="submit">{{ taT('Create token') }}</button>
    <button class="btn-small" type="button" ng-if="tk.reauth && tk.canReauth" ng-click="tk.reauthenticate()">{{ taT('Sign in again with company login') }}</button>
  </form>

  <div class="taiga-auth-newtoken" ng-if="tk.created">
    <p><b>{{ taT('New token (shown only now – copy it now):') }}</b></p>
    <code class="taiga-auth-secret taiga-auth-token-plain">{{ tk.created.token }}</code>
    <p ng-if="tk.created.actors.length > 1" class="taiga-auth-hint">{{ taT('Choose per request: header X-Taiga-Actor: human or agent.') }}</p>
    <p><a href="" ng-click="tk.created = null">{{ taT('Done') }}</a></p>
  </div>

  <h3>{{ taT('Tokens') }}</h3>
  <table ng-if="tk.data.tokens.length">
    <tr><th>{{ taT('Name') }}</th><th>{{ taT('Acts as') }}</th><th>{{ taT('Permission') }}</th><th>{{ taT('Expires') }}</th><th>{{ taT('Last used') }}</th><th></th></tr>
    <tr ng-repeat="t in tk.data.tokens" ng-class="{'taiga-auth-inactive': !t.active}">
      <td>{{ t.name }}<br><code>{{ t.prefix }}…</code></td>
      <td>{{ tk.actorText(t) }}</td>
      <td>{{ t.scopes.join(", ") }}</td>
      <td>{{ t.expires_at | date:'dd.MM.yyyy' }}</td>
      <td>{{ t.last_used_at ? (t.last_used_at | date:'dd.MM.yyyy HH:mm') : '–' }}</td>
      <td><button class="btn-small" ng-if="t.active" ng-click="tk.revoke(t)">{{ taT('Revoke') }}</button>
          <span ng-if="t.revoked_at">{{ taT('revoked') }}</span><span ng-if="!t.revoked_at && !t.active">{{ taT('expired') }}</span></td>
    </tr>
  </table>
  <p ng-if="tk.data && !tk.data.tokens.length">{{ taT('No tokens yet.') }}</p>
</section>`;

  const PROJECT_TEMPLATE = `
<section class="taiga-auth-settings taiga-auth-project-agents">
  <h2>{{ taT('Agents') }}</h2>
  <p ng-if="pa.data && !pa.data.agents">{{ taT('Agents are not enabled on this Taiga instance.') }}</p>
  <div ng-if="pa.data.agents">
    <p class="taiga-auth-hint">{{ taT('Members can add agents (agent accounts "Name (Agent: …)"). Agents join every project of their person automatically with the default agent role below and never get more rights than their person. Restrict agents via this role; remove a single agent on the Members page.') }}</p>
    <label class="taiga-auth-inline">{{ taT('Default agent role') }}
      <select name="default_role_id" ng-model="pa.defaultRole" ng-change="pa.saveRole()"
              ng-options="r.id as r.name for r in pa.data.roles"></select></label>
    <h3>{{ taT('Agents in this project') }}</h3>
    <table ng-if="pa.data.twins.length">
      <tr><th>{{ taT('Agent') }}</th><th>{{ taT('Person') }}</th><th>{{ taT('Role') }}</th><th>{{ taT('State') }}</th><th></th></tr>
      <tr ng-repeat="a in pa.data.twins">
        <td>{{ a.full_name }}<br><code>{{ a.username }}</code></td>
        <td>{{ a.owner }}</td>
        <td>{{ a.role || '–' }}</td>
        <td><span class="taiga-auth-state taiga-auth-state-{{ a.state }}">{{ pa.stateText(a.state) }}</span></td>
        <td><button class="btn-small" ng-if="a.state == 'excluded'" ng-click="pa.restore(a)">{{ taT('Add again') }}</button></td>
      </tr>
    </table>
    <p ng-if="!pa.data.twins.length">{{ taT('No agents yet.') }}</p>
    <p class="taiga-auth-hint">{{ taT('suspended: the agent role allows more than the role of its person, or contains administrative permissions; the agent comes back once that is no longer the case.') }}</p>
  </div>
</section>`;

  const DE = {
    "Access tokens": "Zugriffstoken",
    "Access tokens let scripts, integrations and agents (e.g. taiga-mcp) use the Taiga API on your behalf. Limit them to what they need and revoke them when they are no longer used.":
      "Mit Zugriffstoken können Skripte, Integrationen und Agenten (z. B. taiga-mcp) die Taiga-API in Ihrem Namen nutzen. Geben Sie ihnen nur die nötigen Rechte und widerrufen Sie Token, die nicht mehr gebraucht werden.",
    "Your agents": "Ihre Agenten",
    "An agent is a separate account \"{name} (Agent: …)\". It joins your projects automatically with the agent role of the project and never gets more rights than you. Changes made by it are shown under its name.":
      "Ein Agent ist ein eigenes Konto „{name} (Agent: …)“. Es kommt automatisch mit der Agentenrolle des Projekts in Ihre Projekte und bekommt nie mehr Rechte als Sie. Seine Änderungen erscheinen unter seinem Namen.",
    "Agent": "Agent",
    "Agents": "Agenten",
    "Projects": "Projekte",
    "Mails": "Mails",
    "Default ({mode})": "Standard ({mode})",
    "no mails": "keine Mails",
    "to me (plus address)": "an mich (Plus-Adresse)",
    "own address": "eigene Adresse",
    "Email address": "E-Mail-Adresse",
    "Save": "Speichern",
    "Gateway identifier": "Gateway-Kennung",
    "Agent identifier in tokens from the agent gateway (act.sub). Empty: assigned automatically.":
      "Kennung des Agenten in Token vom Agenten-Gateway (act.sub). Leer: wird automatisch zugeordnet.",
    "Remove": "Entfernen",
    "No agents yet.": "Noch keine Agenten.",
    "Short name, e.g. ci or assistant": "Kurzname, z. B. ci oder assistent",
    "Add agent": "Agent hinzufügen",
    "Create new token": "Neues Token erstellen",
    "Name, e.g. CI pipeline or taiga-mcp laptop": "Name, z. B. CI-Pipeline oder taiga-mcp Laptop",
    "Acts as": "Handelt als",
    "me": "ich",
    "an agent": "ein Agent",
    "me or an agent (X-Taiga-Actor header)": "ich oder ein Agent (Header X-Taiga-Actor)",
    "new agent …": "neuer Agent …",
    "Which one?": "Was passt?",
    "Me:": "Ich:",
    "for scripts and fixed processes that work on your behalf.": "für Skripte und feste Abläufe, die in Ihrem Namen arbeiten.",
    "An agent:": "Ein Agent:",
    "for AI agents. Entries appear under your agent. Choose this for every token used by an agent or an MCP server.":
      "für KI-Agenten. Einträge erscheinen unter Ihrem Agenten. Wählen Sie das für jedes Token, das ein Agent oder ein MCP-Server benutzt.",
    "Me or an agent:": "Ich oder ein Agent:",
    "only for components you trust to decide correctly themselves, e.g. a workflow step that enters a reviewed text as you after your approval. Without the X-Taiga-Actor header such a token acts as the agent.":
      "nur für Komponenten, denen Sie zutrauen, selbst richtig zu entscheiden, z. B. ein Workflow-Schritt, der nach Ihrer Genehmigung einen geprüften Text in Ihrem Namen einträgt. Ohne Header X-Taiga-Actor handelt ein solches Token als Agent.",
    "Permission": "Berechtigung",
    "read only": "nur lesen",
    "read and write": "lesen und schreiben",
    "Valid for (days, max. {max})": "Gültig für (Tage, max. {max})",
    "Current TOTP code": "Aktueller TOTP-Code",
    "Creating a token requires a company login from the last 10 minutes.":
      "Zum Erstellen eines Tokens ist eine Firmenanmeldung aus den letzten 10 Minuten nötig.",
    "Agent requests are only accepted from the agent gateway.": "Agenten-Anfragen werden nur vom Agenten-Gateway angenommen.",
    "Create token": "Token erstellen",
    "Sign in again with company login": "Erneut mit Firmenanmeldung anmelden",
    "New token (shown only now – copy it now):": "Neues Token (nur jetzt sichtbar – jetzt kopieren):",
    "Choose per request: header X-Taiga-Actor: human or agent.": "Pro Anfrage wählen: Header X-Taiga-Actor: human oder agent.",
    "Done": "Fertig",
    "Tokens": "Token",
    "Name": "Name",
    "Expires": "Läuft ab",
    "Last used": "Zuletzt verwendet",
    "Revoke": "Widerrufen",
    "revoked": "widerrufen",
    "expired": "abgelaufen",
    "No tokens yet.": "Noch keine Token.",
    "You": "Sie",
    "{agent} (default without header)": "{agent} (Standard ohne Header)",
    "Remove the agent {name}? Its tokens are revoked, its changes stay visible.":
      "Agent {name} entfernen? Seine Token werden widerrufen, seine Änderungen bleiben sichtbar.",
    "member": "Mitglied",
    "suspended": "ausgesetzt",
    "excluded": "entfernt",
    "not a member": "kein Mitglied",
    "Agents are not enabled on this Taiga instance.": "Agenten sind in dieser Taiga-Instanz nicht eingeschaltet.",
    "Members can add agents (agent accounts \"Name (Agent: …)\"). Agents join every project of their person automatically with the default agent role below and never get more rights than their person. Restrict agents via this role; remove a single agent on the Members page.":
      "Mitglieder können Agenten anlegen (Agentenkonten „Name (Agent: …)“). Agenten kommen automatisch mit der unten gewählten Standard-Agentenrolle in jedes Projekt ihrer Person und bekommen nie mehr Rechte als ihre Person. Schränken Sie Agenten über diese Rolle ein; einzelne Agenten entfernen Sie auf der Seite Mitglieder.",
    "Default agent role": "Standard-Agentenrolle",
    "Agents in this project": "Agenten in diesem Projekt",
    "Person": "Person",
    "Role": "Rolle",
    "State": "Status",
    "Add again": "Wieder aufnehmen",
    "suspended: the agent role allows more than the role of its person, or contains administrative permissions; the agent comes back once that is no longer the case.":
      "ausgesetzt: Die Agentenrolle darf mehr als die Rolle seiner Person oder enthält Administrationsrechte; der Agent kommt zurück, sobald das nicht mehr so ist.",
  };
  (window.taigaAuthPlugins = window.taigaAuthPlugins || []).push((R) => R.translations("de", DE));

  const STATES = { member: "member", suspended: "suspended", excluded: "excluded", none: "not a member" };
  const MAILS = { off: "no mails", owner: "to me (plus address)", custom: "own address" };

  function TokensDirective($tgHttp, $config, $confirm, $window, $tgAuth) {
    function link($scope) {
      const P = window.taigaAuth;
      const api = P.apiBase($config);
      const url = api + "auth-ext/tokens/";
      const me = ($tgAuth.getUser && $tgAuth.getUser()) || null;
      const tk = ($scope.tk = {
        form: { scope: "read", expires_in_days: 30, act_as: "human" },
        canReauth: !!P.capability("reauth"),
        me: me ? (me.full_name_display || me.full_name || me.username) : "",
      });
      const fail = (resp) => $confirm.notify("light-error", P.errMsg(resp));
      const load = () => $tgHttp.get(url).then((r) => {
        tk.data = r.data;
        if (!tk.form.twin_id) tk.form.twin_id = r.data.twins.length ? String(r.data.twins[0].id) : "new";
      });
      tk.agentTokens = () => tk.data && tk.data.agents && tk.data.agent_static_tokens;
      tk.maxDays = () => (tk.data ? (tk.form.act_as != "human" ? tk.data.agent_max_days : tk.data.max_days) : 0);
      tk.stateText = (s) => P.t(STATES[s] || s);
      tk.mailText = (m) => P.t(MAILS[m] || m);
      tk.actorText = (t) => {
        const agent = t.twin ? t.twin.full_name : "";
        if (!t.twin) return P.t("You");
        if (!t.allow_human) return agent;
        return P.t("You") + " / " + P.t("{agent} (default without header)", { agent: agent });
      };
      tk.create = () => {
        tk.reauth = false;
        const f = tk.form;
        const body = {
          name: f.name, scopes: [f.scope], expires_in_days: f.expires_in_days, totp_code: f.totp_code, act_as: f.act_as,
        };
        if (f.act_as != "human") {
          if (f.twin_id == "new") body.new_twin_name = f.new_twin_name; else body.twin_id = parseInt(f.twin_id, 10);
        }
        $tgHttp.post(url, body).then((r) => {
          tk.created = r.data; f.name = ""; f.totp_code = ""; f.new_twin_name = ""; f.twin_id = null; load();
        }, (resp) => {
          const d = (resp && resp.data) || {};
          if (JSON.stringify(d).indexOf("reauth_required") >= 0) tk.reauth = true;
          fail(resp);
        });
      };
      tk.reauthenticate = () => {
        P.capability("reauth")($config, $window, tk.data.idp, "/user-settings/contrib/taiga-auth-tokens");
      };
      tk.revoke = (t) => { $tgHttp.post(url + t.id + "/revoke", {}).then(load, fail); };
      tk.addAgent = () => {
        $tgHttp.post(url + "twins/", { name: tk.agentName }).then(() => { tk.agentName = ""; load(); }, fail);
      };
      tk.removeAgent = (a) => {
        if (!$window.confirm(P.t("Remove the agent {name}? Its tokens are revoked, its changes stay visible.", { name: a.full_name }))) return;
        $tgHttp.post(url + "twins/" + a.id + "/deactivate", {}).then(() => { tk.form.twin_id = null; load(); }, fail);
      };
      tk.mailChanged = (a) => {
        if (a.mail_mode == "custom") { a.email = ""; return; }  // saved with the button
        tk.saveMail(a);
      };
      tk.saveMail = (a) => {
        $tgHttp.patch(url + "twins/" + a.id, { mail_mode: a.mail_mode, email: a.email }).then(load, (resp) => { fail(resp); load(); });
      };
      tk.saveActId = (a) => { $tgHttp.patch(url + "twins/" + a.id, { act_id: a.act_id }).then(load, fail); };
      load();
    }
    return { restrict: "EA", scope: true, template: TEMPLATE, link: link };
  }

  function ProjectAgentsDirective($tgHttp, $config, $confirm) {
    function link($scope) {
      const P = window.taigaAuth;
      const pa = ($scope.pa = {});
      const fail = (resp) => $confirm.notify("light-error", P.errMsg(resp));
      const base = () => P.apiBase($config) + "auth-ext/tokens/projects/" + $scope.projectId + "/agents";
      const show = (r) => { pa.data = r.data; pa.defaultRole = r.data.default_role_id; };
      const load = () => { if ($scope.projectId) $tgHttp.get(base()).then(show, fail); };
      pa.stateText = (s) => P.t(STATES[s] || s);
      pa.saveRole = () => {
        $tgHttp.put(base(), { default_role_id: pa.defaultRole }).then((r) => {
          show(r); $confirm.notify("success");
        }, (resp) => { fail(resp); load(); });
      };
      pa.restore = (a) => { $tgHttp.post(base() + "/" + a.id + "/restore", {}).then(show, fail); };
      $scope.$on("project:loaded", load);
      load();
    }
    return { restrict: "EA", scope: true, template: PROJECT_TEMPLATE, link: link };
  }

  angular.module("taigaContrib.taigaAuthTokens", [])
    .directive("tgTaigaAuthTokens", ["$tgHttp", "$tgConfig", "$tgConfirm", "$window", "$tgAuth", TokensDirective])
    .directive("tgTaigaAuthProjectAgents", ["$tgHttp", "$tgConfig", "$tgConfirm", ProjectAgentsDirective]);
})();
