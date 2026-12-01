"""The public check form.

The two boxes and their texts are versioned (:data:`CONSENT_VERSION`); the
version and the time are stored with each request. Change the version
whenever a text changes.
"""

from __future__ import annotations

import re

from django import forms

from .hostnames import HostnameRefused, clean_public_hostname

CONSENT_VERSION = "2026-11-30.1"

AUTHORISATION_TEXT = ("I am allowed to have this website checked (I own it, or I work on "
                      "behalf of its owner).")
CONTACT_TEXT = ("Mercury Ward / Iceberg Digital may contact me about these results "
                "(optional).")

#: Name of the hidden honeypot field (people never see or fill it).
HONEYPOT_FIELD = "website"

#: Links and addresses do not belong in a name (the name is used in e-mails).
_URLISH = re.compile(r"(://|www\.|[<>@])", re.IGNORECASE)
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


def _plain_text(value: str, label: str) -> str:
    value = " ".join((value or "").split())
    if _CONTROL.search(value) or _URLISH.search(value):
        raise forms.ValidationError(f"Please enter only your {label}, without links or "
                                    "e-mail addresses.")
    return value


class PublicCheckForm(forms.Form):
    email = forms.EmailField(label="E-mail address for the report", max_length=254)
    full_name = forms.CharField(label="Your name", max_length=200, required=False)
    company = forms.CharField(label="Company", max_length=200, required=False)
    domain = forms.CharField(label="Website address", max_length=253,
                             help_text="For example example.co.uk")
    authorised = forms.BooleanField(
        label=AUTHORISATION_TEXT, required=True,
        error_messages={"required": "Please confirm that you are allowed to have this "
                                    "website checked."})
    # Optional and separate; never ticked in advance (no initial value).
    contact = forms.BooleanField(label=CONTACT_TEXT, required=False)
    website = forms.CharField(required=False, label="Leave this field empty")

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["email"].widget.attrs.update(autocomplete="email")
        self.fields["full_name"].widget.attrs.update(autocomplete="name")
        self.fields["company"].widget.attrs.update(autocomplete="organization")
        self.fields["domain"].widget.attrs.update(autocomplete="url", inputmode="url",
                                                  placeholder="example.co.uk")
        self.fields[HONEYPOT_FIELD].widget.attrs.update(tabindex="-1", autocomplete="off")

    def is_bot(self) -> bool:
        """True when the hidden field was filled in (only bots do that)."""
        return bool((self.data.get(HONEYPOT_FIELD) or "").strip())

    def clean_email(self):
        return self.cleaned_data["email"].strip()

    def clean_full_name(self):
        return _plain_text(self.cleaned_data.get("full_name", ""), "name")

    def clean_company(self):
        return _plain_text(self.cleaned_data.get("company", ""), "company name")

    def clean_domain(self):
        try:
            return clean_public_hostname(self.cleaned_data.get("domain", ""))
        except HostnameRefused as exc:
            raise forms.ValidationError(str(exc)) from None
