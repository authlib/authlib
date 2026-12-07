Added
~~~~~

- ``authlib.oidc.backchannel`` provides ``SessionIDClaimMixin``. It adds the
  ``sid`` claim to the ID tokens of the authorization code, implicit and
  hybrid flows (OpenID Connect Back-Channel Logout 1.0 §2.1).
- ``OpenIDImplicitGrant`` and ``OpenIDHybridGrant`` have a
  ``get_authorization_request_claims`` method. Override it to add claims to
  the ID tokens of the authorization endpoint.
