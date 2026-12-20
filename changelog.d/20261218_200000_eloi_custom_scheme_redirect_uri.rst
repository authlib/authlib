Fixed
~~~~~

- The client registration endpoint accepts private-use URI scheme redirect
  URIs without a host, like ``com.example.app:/oauth2redirect``, when the
  scheme contains a period (RFC 8252 §7.1 and §8.4). :issue:`1098`
