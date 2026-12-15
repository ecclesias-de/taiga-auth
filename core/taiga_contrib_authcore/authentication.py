"""JWT authentication with a policy check (replaces taiga.auth.authentication.JWTAuthentication).

In addition to Taiga's check: the token must carry `tam`/`tep` that match the user's current
policy. That way, old tokens (from before the rollout), tokens after a policy change and
tokens of service users stop working immediately. Cost: one DB query (select_related).
"""
from django.utils.translation import gettext_lazy as _

from taiga.auth.authentication import JWTAuthentication
from taiga.auth.exceptions import AuthenticationFailed, InvalidToken
from taiga.auth.settings import api_settings



class PolicyJWTAuthentication(JWTAuthentication):
    def get_user(self, validated_token):
        from .policy import check_token_claims  # lazy: auth classes are loaded before the app registry
        try:
            user_id = validated_token[api_settings.USER_ID_CLAIM]
        except KeyError:
            raise InvalidToken(_("Token contained no recognizable user identification"))
        try:
            user = (self.user_model.objects.select_related("auth_policy", "auth_policy__idp")
                    .get(**{api_settings.USER_ID_FIELD: user_id}))
        except self.user_model.DoesNotExist:
            raise AuthenticationFailed(_("User not found"), code="user_not_found")
        user._authcore_policy = getattr(user, "auth_policy", None)
        if user._authcore_policy is None:
            user._authcore_policy = False  # forces "no_policy" without another query
        reason = check_token_claims(user, validated_token.payload) if user._authcore_policy else "no_policy"
        if reason:
            raise AuthenticationFailed(_("Token is no longer valid"), code="token_not_valid")
        return user
