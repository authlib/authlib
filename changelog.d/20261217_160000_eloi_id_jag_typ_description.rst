Fixed
~~~~~

- The ID-JAG grant returns ``invalid_grant`` when the ``typ`` header of the
  assertion contains characters not allowed in ``error_description``, such as
  ``"``. It used to raise ``ValueError``. The error description no longer
  repeats the ``typ`` value.
