package client

import "github.com/honeybbq/teamspeak-go/internal/request"

// Where each stable voice command's answer actually arrives.
//
// ServerQuery answers a query with nameless rows followed by error. The voice
// protocol often does not: it answers servergrouplist with a named
// notifyservergrouplist command, clientgetuidfromclid with
// notifyclientuidfromclid, and so on. A client that only collects nameless rows
// reports an empty success for every one of those.
//
// Most notifications carry no return_code, so nothing on the wire ties one to
// the command that caused it. The pairing is a property of the command, and
// this table is where stable commands live. It was measured command by command
// against TS3 3.13.8 and TS6 6.0.0-beta13.1, which answer identically.
//
// Experimental protocol packages (file/s3, stream) attach their own
// request.ResponseSpec directly to each teamspeak.Request via
// internal/request.WithResponse instead of registering undocumented command
// names in this stable table.
//
// Commands not listed here and without an attached ResponseSpec answer with
// nameless rows, or with nothing.

func inline(notifications ...string) *request.ResponseSpec {
	return &request.ResponseSpec{Notifications: notifications}
}

func fileTransfer(answer string) *request.ResponseSpec {
	return &request.ResponseSpec{Correlated: &request.Correlation{
		Key:           "clientftfid",
		Failure:       "notifystatusfiletransfer",
		Notifications: []string{answer, "notifystatusfiletransfer"},
	}}
}

var responses = map[string]*request.ResponseSpec{
	"apikeyadd":              inline("notifyapikeyadd"),
	"apikeylist":             inline("notifyapikeylist"),
	"banfind":                inline("notifybanfind"),
	"banlist":                inline("notifybanlist"),
	"channelclientpermlist":  inline("notifychannelclientpermlist"),
	"channelcreate":          {Notifications: []string{"notifychannelcreated"}, OwnRowsOnly: true},
	"channelgetdescription":  inline("notifychanneledited"),
	"channelgroupadd":        inline("notifychannelgrouplist"),
	"channelgroupclientlist": inline("notifychannelgroupclientlist"),
	"channelgroupcopy":       inline("notifychannelgrouplist"),
	"channelgrouplist":       inline("notifychannelgrouplist"),
	"channelgrouppermlist":   inline("notifychannelgrouppermlist"),
	"channelpermlist":        inline("notifychannelpermlist"),
	"clientdbfind":           inline("notifyclientdbfind"),
	"clientdblist":           inline("notifyclientdblist"),
	"clientgetdbidfromuid":   inline("notifyclientdbidfromuid"),
	"clientgetids":           inline("notifyclientids"),
	"clientgetnamefromdbid":  inline("notifyclientnamefromdbid"),
	"clientgetnamefromuid":   inline("notifyclientnamefromuid"),
	"clientgetuidfromclid":   inline("notifyclientuidfromclid"),
	// Matched on the echoed clid, wherever the row falls against the error, and
	// for the same reason as getconnectioninfo below: notifyclientupdated is
	// sent whenever any client changes, so the row answering clientgetvariables
	// clid=7 is the one with clid=7. Measured with the command while others
	// were in flight, 600 times a server: on TeamSpeak 6 6.0.0-beta13.1, 2
	// came back with error id=0 ahead of the row, and so with no row; on
	// TeamSpeak 3 3.13.8, none of 600.
	"clientgetvariables": {Correlated: &request.Correlation{
		Key: "clid", Notifications: []string{"notifyclientupdated"},
	}},
	"clientpermlist":            inline("notifyclientpermlist"),
	"clientsetserverquerylogin": inline("notifyclientserverqueryloginpassword"),
	"complainlist":              inline("notifycomplainlist"),
	"ftgetfileinfo":             inline("notifyfileinfo"),
	"ftgetfilelist":             inline("notifyfilelist"),
	"ftinitdownload":            fileTransfer("notifystartdownload"),
	"ftinitupload":              fileTransfer("notifystartupload"),
	"ftlist":                    inline("notifyfiletransferlist"),
	// Matched on the echoed clid, wherever the row falls against the error:
	// TeamSpeak 6 sent error id=0 ahead of the notifyconnectioninfo row in about
	// 3% of the commands (6 of 240) when four were in flight at once, never with
	// one at a time (over 800 sequential commands, both servers); TeamSpeak 3
	// never did. Rows for the same client also arrive unprompted, when the target
	// answers the server's notifyconnectioninforequest, so a row's position says
	// nothing about which command it answers; the echo does.
	"getconnectioninfo": {Correlated: &request.Correlation{
		Key: "clid", Notifications: []string{"notifyconnectioninfo"},
	}},
	"logview":                     inline("notifyserverlog"),
	"messageget":                  inline("notifymessage"),
	"messagelist":                 inline("notifymessagelist"),
	"permfind":                    inline("notifypermfind"),
	"permget":                     inline("notifypermget"),
	"permissionlist":              inline("notifypermissionlist"),
	"permoverview":                inline("notifypermoverview"),
	"privilegekeyadd":             inline("notifytokenadd"),
	"privilegekeylist":            inline("notifytokenlist"),
	"servergroupadd":              inline("notifyservergrouplist"),
	"servergroupclientlist":       inline("notifyservergroupclientlist"),
	"servergroupcopy":             inline("notifyservergrouplist"),
	"servergetvariables":          inline("notifyserverupdated"),
	"servergrouplist":             inline("notifyservergrouplist"),
	"servergrouppermlist":         inline("notifyservergrouppermlist"),
	"servergroupsbyclientid":      inline("notifyservergroupsbyclientid"),
	"serverrequestconnectioninfo": inline("notifyserverconnectioninfo"),
	"servertemppasswordlist":      inline("notifyservertemppasswordlist"),
	"tokenadd":                    inline("notifytokenadd"),
	"tokenlist":                   inline("notifytokenlist"),
}

// responseFor returns the response shape of a stable command, or nil for plain rows.
func responseFor(command string) *request.ResponseSpec {
	return responses[command]
}
