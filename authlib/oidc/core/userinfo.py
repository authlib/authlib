from joserfc import jwt
from joserfc.errors import UnsupportedAlgorithmError
from joserfc.jws import JWSRegistry

from authlib._joserfc_helpers import import_any_key
from authlib.oauth2.rfc6749.authorization_server import AuthorizationServer
from authlib.oauth2.rfc6749.authorization_server import OAuth2Request
from authlib.oauth2.rfc6749.resource_protector import ResourceProtector
from authlib.oauth2.rfc6749.responses import JsonResponse
from authlib.oauth2.rfc6749.responses import OAuth2Response
from authlib.oauth2.rfc6750.errors import InvalidTokenError

from .claims import UserInfo
from .grants.util import generate_client_user_info
from .grants.util import get_requested_claims


class UserInfoEndpoint:
    """OpenID Connect Core UserInfo Endpoint.

    This endpoint returns information about a given user, as a JSON payload or as a JWT.
    It must be subclassed and a few methods needs to be manually implemented::

        class UserInfoEndpoint(oidc.core.UserInfoEndpoint):
            def get_issuer(self):
                return "https://auth.example"

            def generate_user_info(self, user, scope, claims):
                return UserInfo(
                    sub=user.id,
                    name=user.name,
                    ...
                ).filter(scope, claims)

            def resolve_private_key(self):
                return server_private_jwk_set()

    It is also needed to pass a :class:`~authlib.oauth2.rfc6749.ResourceProtector` instance
    with a registered :class:`~authlib.oauth2.rfc6749.TokenValidator` at initialization,
    so the access to the endpoint can be restricter to valid token bearers::

        resource_protector = ResourceProtector()
        resource_protector.register_token_validator(BearerTokenValidator())
        server.register_endpoint(
            UserInfoEndpoint(resource_protector=resource_protector)
        )

    And then you can plug the endpoint to your application::

        @app.route("/oauth/userinfo", methods=["GET", "POST"])
        def userinfo():
            return server.create_endpoint_response("userinfo")

    Some clients send the access token in the request body instead of the
    ``Authorization`` header. To accept them, register
    :class:`~authlib.oauth2.rfc6750.FormEncodedBodyToken` on the resource
    protector::

        resource_protector.register_extension(FormEncodedBodyToken())

    """

    ENDPOINT_NAME = "userinfo"

    def __init__(
        self,
        server: AuthorizationServer | None = None,
        resource_protector: ResourceProtector | None = None,
    ):
        self.server = server
        self.resource_protector = resource_protector

    def create_endpoint_request(self, request: OAuth2Request):
        return self.server.create_oauth2_request(request)

    def __call__(self, request: OAuth2Request):
        token = self.resource_protector.acquire_request_token(request, ["openid"])
        client = self.get_token_client(token)
        if client is None:
            raise InvalidTokenError()

        user = self.get_token_user(token)
        if user is None:
            raise InvalidTokenError()

        claims_request = self.get_token_claims_request(token)
        user_info = generate_client_user_info(
            self,
            client,
            user,
            token.get_scope(),
            get_requested_claims(claims_request, "userinfo"),
        )

        if alg := client.client_metadata.get("userinfo_signed_response_alg"):
            algorithms = self.get_supported_algorithms()
            if alg not in algorithms:
                raise UnsupportedAlgorithmError(f"Algorithm of '{alg}' is not allowed")

            # If signed, the UserInfo Response MUST contain the Claims iss
            # (issuer) and aud (audience) as members. The iss value MUST be
            # the OP's Issuer Identifier URL. The aud value MUST be or
            # include the RP's Client ID value.
            user_info["iss"] = self.get_issuer()
            user_info["aud"] = client.client_id

            key = import_any_key(self.resolve_private_key())
            data = jwt.encode({"alg": alg}, user_info, key, algorithms)
            return OAuth2Response(200, data, [("Content-Type", "application/jwt")])

        return JsonResponse(user_info)

    def get_token_client(self, token):
        """Return the client the access token was issued to.
        By default, it calls ``token.get_client()``.
        With :ref:`specs/rfc9068` JWT access tokens, developers must
        re-implement this method::

            def get_token_client(self, token):
                return self.server.query_client(token["client_id"])

        If it returns ``None``, the endpoint returns an ``invalid_token``
        error.

        :param token: The access token returned by the resource protector.
        """
        return token.get_client()

    def get_token_user(self, token):
        """Return the user the access token was issued for.
        By default, it calls ``token.get_user()``.
        With :ref:`specs/rfc9068` JWT access tokens, developers must
        re-implement this method::

            def get_token_user(self, token):
                return User.get(token["sub"])

        If it returns ``None``, for instance when the user was deleted, the
        endpoint returns an ``invalid_token`` error. JWT access tokens stay
        valid until they expire, so this is the way to deny access to a user.

        :param token: The access token returned by the resource protector.
        """
        return token.get_user()

    def get_token_claims_request(self, token):
        """Return the ``claims`` parameter of the authorization request that
        the access token was issued for, or ``None``. By default, there is
        none. With :class:`~authlib.oidc.core.ClaimsParameter`, store
        ``request.claims_request`` with the token, then return it::

            def get_token_claims_request(self, token):
                return token.claims_request

        :param token: The access token returned by the resource protector.
        """
        return None

    def get_server_metadata(self) -> dict:
        """Return the server metadata. :meth:`get_supported_algorithms` reads
        ``userinfo_signing_alg_values_supported`` from it::

            def get_server_metadata(self):
                return {
                    "userinfo_signing_alg_values_supported": ["RS256", "PS256"],
                }

        :return: a dict of server metadata
        """
        return {}

    def get_supported_algorithms(self) -> list[str]:
        """Return the supported algorithms for userinfo signing.
        By default, it returns ``userinfo_signing_alg_values_supported`` from
        :meth:`get_server_metadata`. If the server does not publish it, it
        returns the recommended algorithms from ``joserfc``.

        Without ``userinfo_signing_alg_values_supported``, client registration
        accepts any ``userinfo_signed_response_alg``. A client that registers
        another algorithm then gets an error from this endpoint. Publish the
        metadata to reject such clients at registration.

        Developer can override this method to customize the supported algorithms::

            def get_supported_algorithms(self) -> list[str]:
                return ["RS256"]
        """
        algorithms = self.get_server_metadata().get(
            "userinfo_signing_alg_values_supported"
        )
        if algorithms is None:
            return JWSRegistry.recommended

        return algorithms

    def generate_user_info(self, user, scope: str, claims: dict | None) -> UserInfo:
        """
        Generate a :class:`~authlib.oidc.core.UserInfo` object for an user::

            def generate_user_info(self, user, scope, claims):
                return UserInfo(
                    given_name=user.given_name,
                    family_name=user.last_name,
                    email=user.email,
                    ...
                ).filter(scope, claims)

        ``claims`` are the claims that the ``userinfo`` member of the
        ``claims`` parameter requests, or ``None``. See
        :class:`~authlib.oidc.core.ClaimsParameter`.

        This method must be implemented by developers.
        """
        raise NotImplementedError()

    def get_client_sub(self, client, sub):
        """Return the ``sub`` claim of the user for this client.

        ``sub`` is the ``sub`` claim that :meth:`generate_user_info` returns.
        Override this method when the ``sub`` claim depends on the client, for
        instance with pairwise subject identifiers, per OpenID Connect Core
        §8.1::

            def get_client_sub(self, client, sub):
                if client.client_metadata.get("subject_type") == "pairwise":
                    return compute_pairwise_sub(client, sub)
                return sub

        The UserInfo response uses it. Override it with the same result in
        every class that implements :meth:`generate_user_info`, and in
        :meth:`~authlib.oidc.backchannel.BackchannelLogoutSender.get_client_sub`.
        Defaults to ``sub`` unchanged.
        """
        return sub

    def get_issuer(self) -> str:
        """The OP's Issuer Identifier URL.

        The value is used to fill the ``iss`` claim that is mandatory in signed userinfo::

            def get_issuer(self) -> str:
                return "https://auth.example"

        This method must be implemented by developers to support JWT userinfo.
        """
        raise NotImplementedError()

    def resolve_private_key(self):
        """Return the server JSON Web Key Set.

        This is used to sign userinfo payloads::

            def resolve_private_key(self):
                return server_private_jwk_set()

        This method must be implemented by developers to support JWT userinfo signing.
        """
        return None  # pragma: no cover
