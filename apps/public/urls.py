from django.urls import path

from . import views

app_name = "public"

urlpatterns = [
    path("check/", views.check, name="check"),
    path("check/sent/", views.sent, name="sent"),
    path("check/started/", views.started, name="started"),
    path("check/confirm/<str:token>/", views.confirm, name="confirm"),
    path("privacy/", views.privacy, name="privacy"),
]
