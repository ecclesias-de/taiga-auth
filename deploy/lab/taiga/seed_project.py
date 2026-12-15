# manage.py shell < seed_project.py  (idempotent): project "Lab", stories/tasks, role "Agent"
from django.contrib.auth import get_user_model
from taiga.projects.models import Project, ProjectTemplate, Membership
from taiga.projects.userstories.models import UserStory
from taiga.projects.tasks.models import Task
from taiga.users.models import Role

admin = get_user_model().objects.get(username="admin")
project = Project.objects.filter(slug="lab").first()
if project is None:
    tmpl = ProjectTemplate.objects.get(slug="scrum")
    project = Project.objects.create(name="Lab", slug="lab", description="taiga-auth-lab", owner=admin,
                                     creation_template=tmpl, is_backlog_activated=True,
                                     is_issues_activated=False, is_wiki_activated=False, is_epics_activated=False)
    print("project lab created")
role, created = Role.objects.get_or_create(project=project, slug="agent", defaults={
    "name": "Agent", "computable": False,
    "permissions": ["view_project", "view_us", "add_us", "modify_us", "comment_us",
                    "view_tasks", "add_task", "modify_task", "comment_task"]})
print("role agent", "created" if created else "exists")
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
