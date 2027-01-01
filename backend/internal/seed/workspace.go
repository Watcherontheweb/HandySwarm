package seed

// newWorkspaceTemplate defines the additional types offered when creating a workspace.
func newWorkspaceTemplate(id string) *Template {
	var name, folder string
	var rooms []TemplateRoom
	switch id {
	case "team":
		name, folder = "Team/Work", "Team"
		rooms = []TemplateRoom{{Name: "general"}, {Name: "announcements"}}
	case "project":
		name, folder = "Project", "Project"
		rooms = []TemplateRoom{{Name: "project"}, {Name: "tasks"}}
	case "personal":
		name = "Personal"
	case "blank":
		name = "Blank/Other"
	default:
		return nil
	}
	t := &Template{ID: id, Name: name, Everyone: 5}
	base := Load().TemplateByID("family")
	for _, r := range base.Roles {
		r.Note = ""
		switch r.Key {
		case "head":
			r.Key, r.Name = "owner", "Owner"
		case "adult":
			r.Key, r.Name = "member", "Member"
		case "child":
			r.Key, r.Name = "restricted", "Restricted member"
		case "helper":
			r.Key, r.Name = "bot", "Bot"
		default:
			continue
		}
		t.Roles = append(t.Roles, r)
	}
	t.Assign.Owner, t.Assign.Adult, t.Assign.Minor, t.Assign.Agent = "owner", "member", "restricted", "bot"
	if len(rooms) > 0 {
		t.Folders = make([]struct {
			Name  string         `json:"name"`
			Rooms []TemplateRoom `json:"rooms"`
		}, 1)
		t.Folders[0].Name, t.Folders[0].Rooms = folder, rooms
	}
	return t
}

// WorkspaceTemplate returns a template that can be chosen for a new workspace.
func (d Data) WorkspaceTemplate(id string) *Template {
	switch id {
	case "family", "team", "project", "personal", "blank":
		return d.TemplateByID(id)
	}
	return nil
}
