from django.urls import path

from .views import client_ip_diag, healthz

urlpatterns = [
    path('healthz', healthz, name='healthz'),
    # Temporary, staff only, off unless DIAG_CLIENT_IP_ENABLED (404 otherwise).
    path('ops/client-ip/', client_ip_diag, name='ops-client-ip'),
]
