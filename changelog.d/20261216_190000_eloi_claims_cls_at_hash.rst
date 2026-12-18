Fixed
~~~~~

- The web clients check the ``at_hash`` claim of the ID token when a
  ``claims_cls`` is given. They only checked it with the default class.
