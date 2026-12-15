from django.urls import path

from . import views

urlpatterns = [
    path("discover", views.Discover.as_view()),
    path("<slug:slug>/start", views.Start.as_view()),
    path("<slug:slug>/callback", views.Callback.as_view()),
]
