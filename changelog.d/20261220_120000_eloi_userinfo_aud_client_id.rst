Fixed
~~~~~

- The signed UserInfo response reads its ``aud`` claim from
  ``ClientMixin.get_client_id``, instead of a ``client_id`` attribute that
  the client model may not have.
