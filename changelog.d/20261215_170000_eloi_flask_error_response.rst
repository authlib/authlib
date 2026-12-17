Fixed
~~~~~

- The Flask ``ResourceProtector`` decorator does not run the view when a custom
  ``raise_error_response`` returns a response instead of raising an exception.
  The client gets this response. Before, the view ran without a valid token.
