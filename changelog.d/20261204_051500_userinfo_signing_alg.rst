Fixed
~~~~~

- The UserInfo endpoint signs responses with the algorithms of
  ``userinfo_signing_alg_values_supported`` when the server publishes it in
  ``UserInfoEndpoint.get_server_metadata``. :issue:`1089`
