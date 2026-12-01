"""The browser service: runs the browser scanners for a worker that cannot.

Railway does not allow the seccomp profile Chromium's sandbox needs, so with
``BROWSER_SCANS="remote"`` the worker sends each browser scan to this service
on its own server (full image, profile on) and stores the answer itself:

* worker → service: one signed HTTPS ``POST /v1/scan`` per scan (scanner slug
  and target only), see :mod:`apps.browserd.client`;
* service: checks the signature, runs that one browser scanner and answers
  with its result, signed too, see :mod:`apps.browserd.views`.

The service never connects to the database or Redis and keeps no state; the
policy gate, redaction and saving stay in the worker. Guide:
docs/deploy-browser-service.md
"""
