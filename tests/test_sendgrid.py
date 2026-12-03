"""SendGrid HTTP API e-mail backend (apps/core/sendgrid.py). No network: the
HTTP session is mocked."""

import base64
from unittest import mock

import requests
from django.core import mail
from django.core.mail import EmailMessage, EmailMultiAlternatives
from django.test import SimpleTestCase, TestCase, override_settings

from apps.core import sendgrid
from apps.core.sendgrid import SendGridBackend, SendGridError, build_payload

KEY = "SG.test-placeholder-key"
BACKEND = "apps.core.sendgrid.SendGridBackend"
NO_TRACKING = {
    "click_tracking": {"enable": False, "enable_text": False},
    "open_tracking": {"enable": False},
    "subscription_tracking": {"enable": False},
}


def response(status, body=None):
    r = mock.Mock()
    r.status_code = status
    r.json.return_value = body if body is not None else {}
    return r


@override_settings(EMAIL_BACKEND=BACKEND, SENDGRID_API_KEY=KEY,
                   SENDGRID_API_URL="https://api.sendgrid.com/v3/mail/send",
                   DEFAULT_FROM_EMAIL="Mercury Ward <no-reply@example.com>")
class SendGridBackendTests(SimpleTestCase):
    def send(self, message, status=202, body=None):
        with mock.patch("requests.Session.post", return_value=response(status, body)) as post:
            sent = message.send(fail_silently=False)
        return sent, post

    def test_posts_one_message_to_the_api(self):
        sent, post = self.send(EmailMessage("Subject line", "Body text", to=["web@example.org"]))
        self.assertEqual(sent, 1)
        self.assertEqual(post.call_count, 1)
        args, kwargs = post.call_args
        self.assertEqual(args[0], "https://api.sendgrid.com/v3/mail/send")
        self.assertEqual(kwargs["headers"], {"Authorization": f"Bearer {KEY}"})
        self.assertFalse(kwargs["allow_redirects"])
        self.assertEqual(kwargs["timeout"], sendgrid.TIMEOUT_SECONDS)
        self.assertEqual(kwargs["json"], {
            "personalizations": [{"to": [{"email": "web@example.org"}]}],
            "from": {"email": "no-reply@example.com", "name": "Mercury Ward"},
            "subject": "Subject line",
            "content": [{"type": "text/plain", "value": "Body text"}],
            "tracking_settings": NO_TRACKING,
        })

    def test_tracking_is_always_switched_off(self):
        # Click tracking would send one-time confirmation links through sendgrid.net.
        plain = EmailMessage("S", "Confirm: https://app.example.org/check/confirm/abc/",
                             to=["a@example.org"])
        html = EmailMultiAlternatives("S", "plain", to=["a@example.org"], cc=["c@example.org"],
                                      bcc=["b@example.org"], reply_to=["r@example.org"])
        html.attach_alternative('<a href="https://app.example.org/x/">x</a>', "text/html")
        html.attach("report.pdf", b"%PDF-1.7 data", "application/pdf")
        html_only = EmailMessage("S", "<p>hi</p>", to=["a@example.org"])
        html_only.content_subtype = "html"
        for message in (plain, html, html_only):
            with self.subTest(message=message):
                self.assertEqual(build_payload(message)["tracking_settings"], NO_TRACKING)
        sent, post = self.send(plain)
        self.assertEqual(post.call_args.kwargs["json"]["tracking_settings"], NO_TRACKING)

    def test_cc_bcc_reply_to_and_html_alternative(self):
        message = EmailMultiAlternatives(
            "S", "plain", from_email="sender@example.com", to=["A <a@example.org>"],
            cc=["c@example.org"], bcc=["b@example.org"], reply_to=["r@example.org"])
        message.attach_alternative("<p>html</p>", "text/html")
        payload = build_payload(message)
        self.assertEqual(payload["from"], {"email": "sender@example.com"})
        self.assertEqual(payload["personalizations"], [{
            "to": [{"email": "a@example.org", "name": "A"}],
            "cc": [{"email": "c@example.org"}],
            "bcc": [{"email": "b@example.org"}],
        }])
        self.assertEqual(payload["reply_to"], {"email": "r@example.org"})
        self.assertEqual(payload["content"], [{"type": "text/plain", "value": "plain"},
                                              {"type": "text/html", "value": "<p>html</p>"}])

    def test_attachment_is_base64(self):
        message = EmailMessage("S", "b", to=["a@example.org"])
        message.attach("report.pdf", b"%PDF-1.7 data", "application/pdf")
        attachment = build_payload(message)["attachments"][0]
        self.assertEqual(base64.b64decode(attachment["content"]), b"%PDF-1.7 data")
        self.assertEqual(attachment["filename"], "report.pdf")
        self.assertEqual(attachment["type"], "application/pdf")
        self.assertEqual(attachment["disposition"], "attachment")

    def test_rejected_message_raises_with_sendgrid_reason_but_not_the_key(self):
        body = {"errors": [{"message": "The from address does not match a verified Sender Identity.",
                            "field": "from"}]}
        with self.assertRaises(SendGridError) as ctx:
            self.send(EmailMessage("S", "b", to=["a@example.org"]), status=403, body=body)
        text = str(ctx.exception)
        self.assertIn("HTTP 403", text)
        self.assertIn("verified Sender Identity", text)
        self.assertNotIn(KEY, text)

    def test_network_error_raises_without_details(self):
        with mock.patch("requests.Session.post",
                        side_effect=requests.ConnectionError(f"failed with {KEY}")):
            with self.assertRaises(SendGridError) as ctx:
                EmailMessage("S", "b", to=["a@example.org"]).send()
        self.assertIn("could not be reached (ConnectionError)", str(ctx.exception))
        self.assertNotIn(KEY, str(ctx.exception))

    def test_fail_silently_returns_zero(self):
        with mock.patch("requests.Session.post", return_value=response(500)):
            sent = EmailMessage("S", "b", to=["a@example.org"]).send(fail_silently=True)
        self.assertEqual(sent, 0)

    @override_settings(SENDGRID_API_KEY="")
    def test_missing_key_is_an_error_and_nothing_is_sent(self):
        with mock.patch("requests.Session.post") as post:
            with self.assertRaisesMessage(SendGridError, "SENDGRID_API_KEY is not set"):
                EmailMessage("S", "b", to=["a@example.org"]).send()
        post.assert_not_called()

    @override_settings(DEFAULT_FROM_EMAIL="not an address")
    def test_invalid_sender_is_an_error(self):
        with mock.patch("requests.Session.post") as post:
            with self.assertRaisesMessage(SendGridError, "MAIL_FROM"):
                EmailMessage("S", "b", to=["a@example.org"]).send()
        post.assert_not_called()

    def test_non_https_url_is_refused(self):
        backend = SendGridBackend(api_url="http://api.sendgrid.com/v3/mail/send")
        with mock.patch("requests.Session.post") as post:
            with self.assertRaisesMessage(SendGridError, "https://"):
                backend.send_messages([EmailMessage("S", "b", to=["a@example.org"])])
        post.assert_not_called()

    def test_session_ignores_proxy_environment(self):
        backend = SendGridBackend()
        backend.open()
        self.assertFalse(backend.session.trust_env)
        backend.close()
        self.assertIsNone(backend.session)


@override_settings(EMAIL_BACKEND=BACKEND, SENDGRID_API_KEY=KEY,
                   DEFAULT_FROM_EMAIL="no-reply@example.com")
class WebPersonMailThroughSendGridTests(TestCase):
    def test_web_person_email_goes_out_through_the_api(self):
        from django.contrib.auth import get_user_model

        from apps.web.domains import send_web_person_email

        user = get_user_model().objects.create_user("sg-user", password="x")
        with mock.patch("requests.Session.post", return_value=response(202)) as post:
            send_web_person_email(user=user, hostname="shop.example.com", token="tok123",
                                  recipient="dev@example.org")
        payload = post.call_args.kwargs["json"]
        self.assertEqual(payload["personalizations"][0]["to"], [{"email": "dev@example.org"}])
        self.assertIn("shop.example.com", payload["subject"])
        self.assertIn("mw-verify=tok123", payload["content"][0]["value"])
        self.assertEqual(len(mail.outbox), 0)  # not the locmem test backend
