Fixed
~~~~~

- The OAuth 1 servers and resource protectors reject timestamps that are more
  than ``EXPIRY_TIME`` seconds in the future. The default is 5 minutes. These
  requests could be replayed after their nonce had expired.
