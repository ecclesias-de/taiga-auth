from django.urls import path

from . import views

urlpatterns = [
    path("", views.TokenList.as_view()),
    path("<int:pk>/revoke", views.TokenRevoke.as_view()),
]
