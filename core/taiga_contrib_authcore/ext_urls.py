from django.urls import path

from . import views

urlpatterns = [
    path("discover", views.Discover.as_view()),
    path("methods", views.Methods.as_view()),
    path("invitation/<str:token>", views.InvitationMethod.as_view()),
]
