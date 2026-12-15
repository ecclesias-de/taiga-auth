from django.urls import path

from . import views

urlpatterns = [
    path("enroll", views.EnrollStart.as_view()),
    path("enroll/confirm", views.EnrollConfirm.as_view()),
    path("register", views.Register.as_view()),
    path("me", views.Me.as_view()),
    path("me/device", views.MeDeviceStart.as_view()),
    path("me/device/confirm", views.MeDeviceConfirm.as_view()),
    path("me/recovery-codes", views.MeRecoveryCodes.as_view()),
]
