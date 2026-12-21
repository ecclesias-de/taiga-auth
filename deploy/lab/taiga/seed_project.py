# manage.py shell < seed_project.py  (idempotent): project "Lab" with epics, stories/tasks
from django.contrib.auth import get_user_model
from taiga.projects.models import Project, ProjectTemplate, Membership
from taiga.projects.userstories.models import UserStory
from taiga.projects.tasks.models import Task

admin = get_user_model().objects.get(username="admin")
project = Project.objects.filter(slug="lab").first()
if project is None:
    tmpl = ProjectTemplate.objects.get(slug="scrum")
    project = Project.objects.create(name="Lab", slug="lab", description="taiga-auth-lab", owner=admin,
                                     creation_template=tmpl, is_backlog_activated=True,
                                     is_issues_activated=False, is_wiki_activated=False, is_epics_activated=True)
    print("project lab created")
# the agent role comes from taiga-auth (agenttokens creates "Agent" for every project)
if not project.is_epics_activated:  # epics for MCP tests (epic tags unlock stories)
    project.is_epics_activated = True
    project.save(update_fields=["is_epics_activated"])
if not Membership.objects.filter(project=project, user=admin).exists():
    Membership.objects.create(project=project, user=admin, role=project.roles.get(slug="product-owner"),
                              is_admin=True, email=admin.email)
if not UserStory.objects.filter(project=project).exists():
    for i in range(1, 4):
        us = UserStory.objects.create(project=project, owner=admin, subject=f"Lab story {i}",
                                      status=project.default_us_status)
        for j in range(1, 3):
            Task.objects.create(project=project, user_story=us, owner=admin, subject=f"Task {i}.{j}",
                                status=project.default_task_status)
    print("stories/tasks created")
