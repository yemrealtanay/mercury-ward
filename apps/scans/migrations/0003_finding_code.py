from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ("scans", "0002_discoveredasset"),
    ]

    operations = [
        migrations.AddField(
            model_name="finding",
            name="code",
            field=models.CharField(blank=True, db_index=True, max_length=100),
        ),
    ]
