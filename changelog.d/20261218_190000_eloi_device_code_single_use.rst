Added
~~~~~

- ``DeviceCodeGrant.delete_device_credential(credential)`` is called before
  the token is issued. Implement it to make the ``device_code`` single-use.
  By default, it does nothing.
