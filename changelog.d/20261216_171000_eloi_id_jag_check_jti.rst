Fixed
~~~~~

- With the documented ``IDJAGGrant.check_jti``, two simultaneous requests could
  use the same ID-JAG. If you copied the example, check and save the ``jti`` in
  one atomic operation.
