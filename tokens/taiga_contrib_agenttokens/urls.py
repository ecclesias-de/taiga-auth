from django.urls import path

from . import views

urlpatterns = [
    path("", views.TokenList.as_view()),
    path("<int:pk>/revoke", views.TokenRevoke.as_view()),
    path("twins/", views.TwinList.as_view()),
    path("twins/<int:pk>", views.TwinDetail.as_view()),
    path("twins/<int:pk>/deactivate", views.TwinDeactivate.as_view()),
    path("projects/<int:pk>/agents", views.ProjectAgents.as_view()),
    path("projects/<int:pk>/agents/<int:twin_id>/restore", views.ProjectAgentRestore.as_view()),
]
