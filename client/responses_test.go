package client

import (
	"context"
	"errors"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	teamspeak "github.com/honeybbq/teamspeak-go"

	"github.com/honeybbq/teamspeak-go/errcode"
	"github.com/honeybbq/teamspeak-go/file/classic"
	"github.com/honeybbq/teamspeak-go/identity"
	"github.com/honeybbq/teamspeak-go/internal/request"
	"github.com/honeybbq/teamspeak-go/internal/wire"
)

// The server answers in order, so the rows before error 1 are command 1's,
// whatever order the two were registered in. They used to go to the newest
// pending command instead.
func TestCommandTracker_KeepsTwoInFlightAnswersApart(t *testing.T) {
	tr := newReadyCommandTracker()
	first, firstDone := tr.register(nil, "", false)
	second, secondDone := tr.register(nil, "", false)

	tr.collect(map[string]string{"cid": "1"}, "")
	tr.resolve(first, nil, 0)
	tr.collect(map[string]string{"clid": "7"}, "")
	tr.resolve(second, nil, 0)

	if got := receive(t, firstDone).Data; !reflect.DeepEqual(got, []map[string]string{{"cid": "1"}}) {
		t.Errorf("first = %v", got)
	}
	if got := receive(t, secondDone).Data; !reflect.DeepEqual(got, []map[string]string{{"clid": "7"}}) {
		t.Errorf("second = %v", got)
	}
}

func TestCommandTracker_TakesDeclaredNotificationAsData(t *testing.T) {
	tr := newReadyCommandTracker()
	rc, done := tr.register(responseFor("servergrouplist"), "", false)
	tr.collect(map[string]string{"sgid": "6"}, "notifyservergrouplist")
	tr.resolve(rc, nil, 0)

	if got := receive(t, done).Data; !reflect.DeepEqual(got, []map[string]string{{"sgid": "6"}}) {
		t.Errorf("data = %v", got)
	}
}

// An event that happens to arrive between a command and its answer is not the
// answer.
func TestCommandTracker_LeavesUndeclaredNotificationsOut(t *testing.T) {
	tr := newReadyCommandTracker()
	rc, done := tr.register(responseFor("servergrouplist"), "", false)
	tr.collect(map[string]string{"clid": "3"}, "notifyclientmoved")
	tr.resolve(rc, nil, 0)

	if got := receive(t, done).Data; len(got) != 0 {
		t.Errorf("data = %v, want none", got)
	}
}

func TestCommandTracker_KeepsOwnRowsWhenTheSpecSaysSo(t *testing.T) {
	tr := newReadyCommandTracker()
	rc, done := tr.register(responseFor("channelcreate"), "", false)
	tr.collect(map[string]string{"cid": "8", "invokerid": "9"}, "notifychannelcreated")
	tr.collect(map[string]string{"cid": "9", "invokerid": "5"}, "notifychannelcreated")
	tr.resolve(rc, nil, 5)

	want := []map[string]string{{"cid": "9", "invokerid": "5"}}
	if got := receive(t, done).Data; !reflect.DeepEqual(got, want) {
		t.Errorf("data = %v, want %v", got, want)
	}
}

func TestCommandTracker_WaitsForTheAnswerAfterTheError(t *testing.T) {
	tr := newReadyCommandTracker()
	rc, done := tr.register(responseFor("ftinitupload"), "4", true)
	tr.resolve(rc, nil, 0)

	select {
	case res := <-done:
		t.Fatalf("resolved before the answer arrived: %v", res)
	case <-time.After(20 * time.Millisecond):
	}

	tr.offerCorrelated("notifystartupload", map[string]string{"clientftfid": "5", "ftkey": "other"})
	tr.offerCorrelated("notifystartupload", map[string]string{"clientftfid": "4", "ftkey": "mine"})
	want := []map[string]string{{"clientftfid": "4", "ftkey": "mine"}}
	if got := receive(t, done).Data; !reflect.DeepEqual(got, want) {
		t.Errorf("data = %v, want %v", got, want)
	}
}

func TestCommandTracker_AcceptsAnAnswerThatBeatsTheError(t *testing.T) {
	tr := newReadyCommandTracker()
	rc, done := tr.register(responseFor("ftinitupload"), "4", true)
	tr.offerCorrelated("notifystartupload", map[string]string{"clientftfid": "4", "ftkey": "k"})
	tr.resolve(rc, nil, 0)

	if got := receive(t, done).Data; len(got) != 1 || got[0]["ftkey"] != "k" {
		t.Errorf("data = %v", got)
	}
}

// A command the table has no entry for (whoami, clientlist, anything sent
// through Exec) has no spec. A notification another command in flight declares
// used to be offered to it all the same, which read through the missing spec
// and panicked, and the transport closed the connection.
func TestCommandTracker_OffersANotificationPastACommandWithoutASpec(t *testing.T) {
	tr := newReadyCommandTracker()
	_, bare := tr.register(nil, "", false)
	_, bareCorrelated := tr.register(nil, "4", true)
	rc, upload := tr.register(responseFor("ftinitupload"), "4", true)
	tr.resolve(rc, nil, 0)

	tr.offerCorrelated("notifystartupload", map[string]string{"clientftfid": "4", "ftkey": "mine"})

	if got := receive(t, upload).Data; len(got) != 1 || got[0]["ftkey"] != "mine" {
		t.Errorf("data = %v, want the declared answer", got)
	}
	for name, done := range map[string]<-chan commandResult{"bare": bare, "bare correlated": bareCorrelated} {
		select {
		case res := <-done:
			t.Errorf("%s command settled by a notification it did not declare: %v", name, res)
		default:
		}
	}
}

// The same through the client: whoami and servergrouplist are in flight
// together, and the group list's notification arrives while both are.
func TestHandleCommandLines_NotificationDeclaredByAnotherCommandInFlight(t *testing.T) {
	c := newTestClient(t)
	whoami, whoamiDone := c.cmdTrack.register(responseFor("whoami"), "", false)
	groups, groupsDone := c.cmdTrack.register(responseFor("servergrouplist"), "", false)

	c.handleCommandLines(c.handler, strings.Join([]string{
		"client_id=7 client_nickname=me",
		"error id=0 msg=ok return_code=" + mustUint32Str(whoami),
		"notifyservergrouplist sgid=6 name=Admin",
		"error id=0 msg=ok return_code=" + mustUint32Str(groups),
	}, "\n"))

	if got := receive(t, whoamiDone); got.Err != nil || len(got.Data) != 1 || got.Data[0]["client_id"] != "7" {
		t.Errorf("whoami = %+v", got)
	}
	if got := receive(t, groupsDone); got.Err != nil || len(got.Data) != 1 || got.Data[0]["sgid"] != "6" {
		t.Errorf("servergrouplist = %+v", got)
	}
}

// The voice protocol answers a refused upload with error id=0 and then a status
// notification; reporting that as success with no key is how the refusal used
// to vanish.
func TestCommandTracker_TurnsAFailureStatusIntoAServerError(t *testing.T) {
	tr := newReadyCommandTracker()
	rc, done := tr.register(responseFor("ftinitupload"), "4", true)
	tr.resolve(rc, nil, 0)
	tr.offerCorrelated("notifystatusfiletransfer", map[string]string{
		"clientftfid": "4", "status": "2568", "msg": "insufficient client permissions",
		"extra_msg": "i_ft_file_upload_power",
	})

	err := receive(t, done).Err
	if !errors.Is(err, errcode.PermissionsClientInsufficient) || !errors.Is(err, teamspeak.ErrServer) {
		t.Errorf("err = %v, want the permissions refusal", err)
	}
	se, ok := errors.AsType[*teamspeak.ServerError](err)
	if !ok || se.ExtraMessage != "i_ft_file_upload_power" {
		t.Errorf("err = %#v, want the extra_msg carried", err)
	}
}

func TestExec_RefusesItsOwnReturnCode(t *testing.T) {
	c := newTestClient(t)
	_, err := c.Exec(ctxWithin(t, time.Second), "clientlist return_code=9")
	if !errors.Is(err, teamspeak.ErrInvalidCommand) {
		t.Errorf("err = %v, want ErrInvalidCommand", err)
	}
}

// A message body is escaped into one parameter, so text that merely contains
// "return_code=" is not a return_code. It used to suppress the real one.
func TestExec_IsNotFooledByReturnCodeText(t *testing.T) {
	sent := captureCommand(t, func(c *Client) error {
		_, err := c.Exec(ctxWithin(t, time.Second), `sendtextmessage targetmode=3 msg=see\sreturn_code=9`)

		return err
	})
	if !strings.HasSuffix(sent, " return_code=1") {
		t.Errorf("sent = %q, want the tracker's return_code appended", sent)
	}
}

func TestExec_FailsFastWithoutAConnection(t *testing.T) {
	id, err := identity.Parse(testClientIdentity)
	if err != nil {
		t.Fatal(err)
	}
	c := mustNew(t, id, "offline")
	_, err = c.Exec(ctxWithin(t, time.Minute), "clientlist")
	if !errors.Is(err, teamspeak.ErrNotConnected) {
		t.Errorf("err = %v, want ErrNotConnected", err)
	}
}

// -uid is a switch. The voice protocol also accepts -uid=1, but that is not the
// documented form, and ServerQuery is not promised to.
func TestFlags_AreSentBare(t *testing.T) {
	sent := captureCommand(t, func(c *Client) error {
		_, err := c.ListClients(t.Context(), teamspeak.ClientListOptions{Away: true})

		return err
	})
	if !strings.HasPrefix(sent, "clientlist -uid -away") {
		t.Errorf("sent = %q", sent)
	}
}

// The answer arrives after the command returns and is matched only by the
// echoed clientftfid, so two negotiations must not share one.
func TestInitFileUpload_GivesEachNegotiationItsOwnID(t *testing.T) {
	ids := make([]string, 0, 2)
	c := newTestClient(t)
	c.wireHook = func(line string) error {
		ids = append(ids, wire.ParseCommand(line).Params["clientftfid"])

		return errCaptured
	}
	ft := classic.New(c, classic.Options{})
	_, _ = ft.InitUpload(t.Context(), 1, "/a", 3, classic.InitUploadOptions{Overwrite: true})
	_, _ = ft.InitUpload(t.Context(), 1, "/b", 3, classic.InitUploadOptions{Overwrite: true})

	if len(ids) != 2 || ids[0] == "" || ids[0] == "0" || ids[0] == ids[1] {
		t.Errorf("clientftfid values = %q, want two distinct non-zero ids", ids)
	}
}

// The permanent list used to name codes by number, and got three wrong: a
// wrong server password (1028) was retried while 1029, "deployment active",
// was not.
func TestDefaultShouldRetry_StopsOnTheRealPermanentRefusals(t *testing.T) {
	permanent := []errcode.Code{
		errcode.ConnectFailedBanned, errcode.BanFlooding, errcode.ServerInvalidPassword,
		errcode.ChannelInvalidPassword, errcode.PermissionsClientInsufficient,
	}
	for _, code := range permanent {
		if DefaultShouldRetry(&teamspeak.ServerError{Code: code}, 1) {
			t.Errorf("retries %v (%d)", code, uint32(code))
		}
	}
	if !DefaultShouldRetry(&teamspeak.ServerError{Code: errcode.ClientTooManyClonesConnected}, 1) {
		t.Error("does not retry 521, which clears once the server reaps the dropped session")
	}
}

// voiceAnswer is one command's answer over the voice protocol: the
// notification that carries it, and a row of it.
type voiceAnswer struct {
	row          map[string]string
	command      string
	notification string
}

// voiceAnswers are what the voice protocol answers with a notification, which
// the table pairs with the command: a raw Exec returned no rows for any of
// them before. Each row is one measured on TeamSpeak 3.13.8 or
// 6.0.0-beta13.1.
var voiceAnswers = []voiceAnswer{
	{
		map[string]string{
			"apikey": "AQD80rwelNMqK1MeMoNb9iq2bRtJ0G9PXbsCDe6", "cldbid": "13", "created_at": "1792225961",
			"expires_at": "1792312361", "id": "8", "scope": "read", "sid": "2", "time_left": "86399",
		},
		"apikeyadd", "notifyapikeyadd",
	},
	{
		map[string]string{
			"cldbid": "13", "created_at": "1792225252", "custom_id": "", "expires_at": "1792311652", "id": "6",
			"scope": "read", "sid": "2", "time_left": "85691",
		},
		"apikeylist", "notifyapikeylist",
	},
	{
		map[string]string{"token": "S7ef32Rddh0QPvjjbHVO0+uD0l2m7RWDv0Gq30gz"},
		"tokenadd", "notifytokenadd",
	},
	{
		map[string]string{
			"token": "wYG6rbjcHftdWY8Xtf+z1KScoyh4Whk12N2RKSs1", "token_created": "1792225280",
			"token_customset": "ident=a value=b", "token_description": "x", "token_id1": "9", "token_id2": "0",
			"token_type": "0",
		},
		"tokenlist", "notifytokenlist",
	},
	{
		map[string]string{"permid": "215", "permsid": "b_client_ban_list", "permvalue": "1"},
		"permget", "notifypermget",
	},
	{
		map[string]string{"virtualserver_clientsonline": "2", "virtualserver_autostart": "1"},
		"servergetvariables", "notifyserverupdated",
	},
	{
		map[string]string{"client_login_password": "eHkRuwwa"},
		"clientsetserverquerylogin", "notifyclientserverqueryloginpassword",
	},
	{
		map[string]string{
			"banid": "13", "created": "1792225536", "duration": "0", "ip": "10.0.0.5", "mytsid": "",
			"reason": "cap", "return_code": "2",
		},
		"banfind", "notifybanfind",
	},
}

func TestResponseTable_VoiceAnswersCarryTheirRows(t *testing.T) {
	for _, tc := range voiceAnswers {
		tr := newReadyCommandTracker()
		rc, done := tr.register(responseFor(tc.command), "", false)
		tr.collect(tc.row, tc.notification)
		tr.resolve(rc, nil, 0)

		if got := receive(t, done).Data; !reflect.DeepEqual(got, []map[string]string{tc.row}) {
			t.Errorf("%s: data = %v, want the %s row", tc.command, got, tc.notification)
		}
	}
}

// The same notification arriving for someone else's request is not this
// command's answer: only the declared one is taken.
func TestResponseTable_LeavesOtherNotificationsOutOfAPermget(t *testing.T) {
	tr := newReadyCommandTracker()
	rc, done := tr.register(responseFor("permget"), "", false)
	tr.collect(map[string]string{"clid": "3"}, "notifyclientmoved")
	tr.collect(map[string]string{"permid": "215", "permvalue": "1"}, "notifypermget")
	tr.resolve(rc, nil, 0)

	want := []map[string]string{{"permid": "215", "permvalue": "1"}}
	if got := receive(t, done).Data; !reflect.DeepEqual(got, want) {
		t.Errorf("data = %v, want %v", got, want)
	}
}

// notifyclientupdated is sent whenever any client changes, and arrives around a
// clientgetvariables and its error as readily as anywhere: the row for the
// client asked about is the answer, whether it comes before or after the error,
// and the others never are.
func TestResponseTable_ClientGetVariablesTakesTheRowForTheClientAskedWhereverItFalls(t *testing.T) {
	row := map[string]string{"clid": "17", "client_version": "3.6.2 [Build: 1695203293]"}
	other := map[string]string{"clid": "2", "client_input_muted": "0", "client_output_muted": "0"}

	t.Run("before the error", func(t *testing.T) {
		tr := newReadyCommandTracker()
		rc, done := tr.register(responseFor("clientgetvariables"), "17", true)
		tr.offerCorrelated("notifyclientupdated", other)
		tr.offerCorrelated("notifyclientupdated", row)
		tr.resolve(rc, nil, 0)

		if got := receive(t, done).Data; !reflect.DeepEqual(got, []map[string]string{row}) {
			t.Errorf("data = %v, want the row for clid 17 only", got)
		}
	})

	// Recorded on TeamSpeak 6 with other commands in flight: error id=0 first.
	t.Run("after the error", func(t *testing.T) {
		tr := newReadyCommandTracker()
		rc, done := tr.register(responseFor("clientgetvariables"), "17", true)
		tr.resolve(rc, nil, 0)
		select {
		case res := <-done:
			t.Fatalf("resolved before the row arrived: %v", res)
		case <-time.After(20 * time.Millisecond):
		}
		tr.offerCorrelated("notifyclientupdated", other)
		select {
		case res := <-done:
			t.Fatalf("a row for another client answered the command: %v", res)
		case <-time.After(20 * time.Millisecond):
		}
		tr.offerCorrelated("notifyclientupdated", row)

		if got := receive(t, done).Data; !reflect.DeepEqual(got, []map[string]string{row}) {
			t.Errorf("data = %v, want the row for clid 17 only", got)
		}
	})
}

// A row for another client is never taken: with only such rows, the command
// keeps waiting for the one it asked for.
func TestResponseTable_ClientGetVariablesNeverTakesARowForAnotherClient(t *testing.T) {
	tr := newReadyCommandTracker()
	rc, done := tr.register(responseFor("clientgetvariables"), "17", true)
	tr.offerCorrelated("notifyclientupdated", map[string]string{"clid": "3", "client_version": "3.6.2"})
	tr.resolve(rc, nil, 0)

	select {
	case res := <-done:
		t.Fatalf("answered with %v, want it to keep waiting", res)
	case <-time.After(20 * time.Millisecond):
	}
}

func connectionInfoRow(clid string) map[string]string {
	return map[string]string{"clid": clid, "connection_client_ip": "192.168.215.1", "connection_ping": "1.0000"}
}

// Recorded on both servers with one command in flight, and the usual order on
// TeamSpeak 6 with several: the row, then the error.
func TestGetConnectionInfo_TakesTheRowThatBeatsTheError(t *testing.T) {
	tr := newReadyCommandTracker()
	rc, done := tr.register(responseFor("getconnectioninfo"), "8", true)
	tr.offerCorrelated("notifyconnectioninfo", connectionInfoRow("8"))
	tr.resolve(rc, nil, 0)

	if got := receive(t, done).Data; !reflect.DeepEqual(got, []map[string]string{connectionInfoRow("8")}) {
		t.Errorf("data = %v", got)
	}
}

// Recorded on TeamSpeak 6 with four commands in flight: the error first, the
// row after. Attributing by position answered ErrNoData here.
func TestGetConnectionInfo_WaitsForTheRowWhenTheErrorComesFirst(t *testing.T) {
	tr := newReadyCommandTracker()
	rc, done := tr.register(responseFor("getconnectioninfo"), "8", true)
	tr.resolve(rc, nil, 0)

	select {
	case res := <-done:
		t.Fatalf("resolved before the row arrived: %v", res)
	case <-time.After(20 * time.Millisecond):
	}
	tr.offerCorrelated("notifyconnectioninfo", connectionInfoRow("3"))
	tr.offerCorrelated("notifyconnectioninfo", connectionInfoRow("8"))
	if got := receive(t, done).Data; !reflect.DeepEqual(got, []map[string]string{connectionInfoRow("8")}) {
		t.Errorf("data = %v", got)
	}
}

// error 33, row 192, row 193, error 34 and so on, as recorded: each command
// gets its own client's row, and two commands for one client both get it.
func TestGetConnectionInfo_KeepsInFlightCommandsApart(t *testing.T) {
	tr := newReadyCommandTracker()
	b1, b1Done := tr.register(responseFor("getconnectioninfo"), "192", true)
	c1, c1Done := tr.register(responseFor("getconnectioninfo"), "193", true)
	b2, b2Done := tr.register(responseFor("getconnectioninfo"), "192", true)
	tr.resolve(b1, nil, 0)
	tr.offerCorrelated("notifyconnectioninfo", connectionInfoRow("192"))
	tr.offerCorrelated("notifyconnectioninfo", connectionInfoRow("193"))
	tr.resolve(c1, nil, 0)
	tr.resolve(b2, nil, 0)

	for clid, done := range map[string]<-chan commandResult{"192": b1Done, "193": c1Done, "192 again": b2Done} {
		got := receive(t, done).Data
		if len(got) != 1 || got[0]["clid"] != clid[:3] {
			t.Errorf("%s: data = %v", clid, got)
		}
	}
}

func TestGetConnectionInfo_FailsOnTheErrorWithoutWaiting(t *testing.T) {
	tr := newReadyCommandTracker()
	rc, done := tr.register(responseFor("getconnectioninfo"), "8", true)
	want := &teamspeak.ServerError{Code: 512, Message: "invalid clientID"}
	tr.resolve(rc, want, 0)

	got := receive(t, done).Err
	if !errors.Is(got, want) {
		t.Errorf("err = %v, want %v", got, want)
	}
}

// setupstream is matched on the return_code of the command itself, which the
// request does not carry: the tracker learns it at registration.
func streamAnnouncement(id, rc string) map[string]string {
	return map[string]string{"id": id, "clid": "5", "name": "screen", "return_code": rc}
}

var testSetupStreamSpec = &request.ResponseSpec{Correlated: &request.Correlation{
	Key: "return_code", Notifications: []string{"notifystreamstarted"},
}}

func registerSetupStream(tr *commandTracker) (uint32, <-chan commandResult) {
	rc, done := tr.register(testSetupStreamSpec, "", false)
	tr.setCorrelation(rc, strconv.FormatUint(uint64(rc), 10))

	return rc, done
}

func TestSetupStream_TakesTheAnnouncementThatBeatsTheError(t *testing.T) {
	tr := newReadyCommandTracker()
	rc, done := registerSetupStream(tr)
	row := streamAnnouncement("7", strconv.Itoa(int(rc)))
	tr.offerCorrelated("notifystreamstarted", row)
	tr.resolve(rc, nil, 0)

	if got := receive(t, done).Data; !reflect.DeepEqual(got, []map[string]string{row}) {
		t.Errorf("data = %v", got)
	}
}

// The order is not promised, so an error that comes first leaves the command
// waiting for its announcement.
func TestSetupStream_WaitsForTheAnnouncementWhenTheErrorComesFirst(t *testing.T) {
	tr := newReadyCommandTracker()
	rc, done := registerSetupStream(tr)
	tr.resolve(rc, nil, 0)

	select {
	case res := <-done:
		t.Fatalf("resolved before the announcement: %v", res)
	case <-time.After(20 * time.Millisecond):
	}
	row := streamAnnouncement("7", strconv.Itoa(int(rc)))
	tr.offerCorrelated("notifystreamstarted", row)
	if got := receive(t, done).Data; !reflect.DeepEqual(got, []map[string]string{row}) {
		t.Errorf("data = %v", got)
	}
}

func TestSetupStream_KeepsConcurrentCommandsApart(t *testing.T) {
	tr := newReadyCommandTracker()
	first, firstDone := registerSetupStream(tr)
	second, secondDone := registerSetupStream(tr)
	// Same name, announced in the opposite order to the commands.
	tr.offerCorrelated("notifystreamstarted", streamAnnouncement("20", strconv.Itoa(int(second))))
	tr.offerCorrelated("notifystreamstarted", streamAnnouncement("10", strconv.Itoa(int(first))))
	tr.resolve(first, nil, 0)
	tr.resolve(second, nil, 0)

	if got := receive(t, firstDone).Data; len(got) != 1 || got[0]["id"] != "10" {
		t.Errorf("first = %v, want stream 10", got)
	}
	if got := receive(t, secondDone).Data; len(got) != 1 || got[0]["id"] != "20" {
		t.Errorf("second = %v, want stream 20", got)
	}
}

// An announcement sent to the other clients of the channel does not echo this
// command's return_code, so it is never taken for the answer.
func TestSetupStream_IgnoresAnnouncementsOfOtherClients(t *testing.T) {
	tr := newReadyCommandTracker()
	rc, done := registerSetupStream(tr)
	tr.offerCorrelated("notifystreamstarted", map[string]string{"id": "3", "clid": "9", "name": "screen"})
	tr.resolve(rc, nil, 0)

	select {
	case res := <-done:
		t.Fatalf("resolved with a foreign stream: %v", res)
	case <-time.After(20 * time.Millisecond):
	}
}

// A refusal settles at once, with or without an announcement ahead of it.
func TestSetupStream_ErrorSettlesTheCommand(t *testing.T) {
	refusal := &teamspeak.ServerError{Code: errcode.PermissionsClientInsufficient}
	for name, announcedFirst := range map[string]bool{"before": true, "after": false} {
		tr := newReadyCommandTracker()
		rc, done := registerSetupStream(tr)
		if announcedFirst {
			tr.offerCorrelated("notifystreamstarted", streamAnnouncement("7", strconv.Itoa(int(rc))))
		}
		tr.resolve(rc, refusal, 0)

		if res := receive(t, done); !errors.Is(res.Err, errcode.PermissionsClientInsufficient) {
			t.Errorf("%s the announcement: err = %v, want the refusal", name, res.Err)
		}
	}
}

// A command that has given up is unregistered, and its late announcement finds
// nobody. The next command never inherits its return_code, also across a reset.
func TestSetupStream_StaleReturnCodeMatchesNothing(t *testing.T) {
	tr := newReadyCommandTracker()
	old, _ := registerSetupStream(tr)
	tr.unregister(old)
	tr.reset(teamspeak.ErrNotConnected)

	rc, done := registerSetupStream(tr)
	if rc == old {
		t.Fatalf("return_code %d was reused after a reset", rc)
	}
	tr.offerCorrelated("notifystreamstarted", streamAnnouncement("7", strconv.Itoa(int(old))))
	tr.resolve(rc, nil, 0)

	select {
	case res := <-done:
		t.Fatalf("resolved with a stale announcement: %v", res)
	case <-time.After(20 * time.Millisecond):
	}
}

// The whole path: Send learns the return_code it appends to the line, and the
// announcement that echoes it comes back as the command's data.
func TestSetupStream_ResolvesWithTheEchoedAnnouncementThroughSend(t *testing.T) {
	for name, announceBeforeError := range map[string]bool{"before the error": true, "after the error": false} {
		c := newTestClient(t)
		c.wireHook = func(line string) error {
			cmd := wire.ParseCommand(line)
			rc := cmd.Params["return_code"]
			if rc == "" {
				t.Errorf("%s: line %q carries no return_code", name, line)
			}
			announce := "notifystreamstarted id=7 clid=5 name=screen return_code=" + rc
			ack := "error id=0 msg=ok return_code=" + rc
			lines := []string{announce, ack}
			if !announceBeforeError {
				lines = []string{ack, announce}
			}
			for _, l := range lines {
				c.handleCommand(c.handler, l)
			}

			return nil
		}
		req, ok := request.WithResponse(
			request.New("setupstream", [][2]string{{"name", "screen"}}),
			testSetupStreamSpec,
		).(teamspeak.Request)
		if !ok {
			t.Fatal("WithResponse did not return teamspeak.Request")
		}
		rows, err := c.Send(ctxWithin(t, time.Second), req)
		if err != nil || len(rows) != 1 || rows[0]["id"] != "7" {
			t.Errorf("%s: rows = %v, err = %v", name, rows, err)
		}
	}
}

// Experimental protocol commands (S3 and stream) are not registered in the
// stable client response table; their packages attach specs per request.
func TestStableResponsesTableExcludesExperimentalCommands(t *testing.T) {
	for _, cmd := range []string{
		"setupstream",
		"s3ft_getpresignedurl", "s3ft_list_files", "s3ft_upload_done_notification",
		"s3ft_deletefile", "s3ft_deletefiles", "s3ft_renamefile", "s3ft_renamefiles",
	} {
		if spec := responseFor(cmd); spec != nil {
			t.Errorf("stable response table unexpectedly contains %q: %+v", cmd, spec)
		}
	}
}

// Attached ResponseSpecs survive CommandMiddleware and LineMiddleware retries
// without leaking to nested commands or Exec calls made with the same ctx.
func TestAttachedResponseSpec_SurvivesMiddlewareRetryAndDoesNotLeak(t *testing.T) {
	endsSpec := &request.ResponseSpec{Correlated: &request.Correlation{
		Key: "return_code", Notifications: []string{"notify_custom_done"}, EndsCommand: true,
	}}
	var attempts int
	var nestedSawWrongSpec bool
	var c *Client
	c = newTestClient(t,
		WithCommandMiddleware(func(next teamspeak.Executor) teamspeak.Executor {
			return teamspeak.ExecutorFunc(func(ctx context.Context, req teamspeak.Request) ([]map[string]string, error) {
				return next.Send(ctx, req)
			})
		}),
		WithLineMiddleware(func(next teamspeak.LineSender) teamspeak.LineSender {
			return func(ctx context.Context, line teamspeak.CommandLine) ([]map[string]string, error) {
				if line.Name == "expcmd" && !strings.Contains(line.Text, "nested=1") && attempts == 0 {
					attempts++
					nestedRows, err := c.Exec(ctx, "expcmd nested=1")
					if err != nil || len(nestedRows) != 0 {
						nestedSawWrongSpec = true
					}
					_, err = next(ctx, line)
					if !errors.Is(err, errcode.ClientIsFlooding) {
						t.Errorf("first attempt err = %v, want flooding", err)
					}
				}

				return next(ctx, line)
			}
		}),
	)

	var expCalls int
	c.wireHook = func(line string) error {
		cmd := wire.ParseCommand(line)
		rc := cmd.Params["return_code"]
		if cmd.Params["nested"] == "1" {
			c.handleCommand(c.handler, "notify_custom_done success=1 return_code="+rc)
			c.handleCommand(c.handler, "error id=0 msg=ok return_code="+rc)
		} else {
			expCalls++
			if expCalls == 1 {
				c.handleCommand(c.handler, "error id=524 msg=flooding return_code="+rc)
			} else {
				c.handleCommand(c.handler, "notify_custom_done success=1 return_code="+rc)
			}
		}

		return nil
	}

	req, ok := request.WithResponse(request.New("expcmd", nil), endsSpec).(teamspeak.Request)
	if !ok {
		t.Fatal("WithResponse did not return teamspeak.Request")
	}
	rows, err := c.Send(ctxWithin(t, time.Second), req)
	if err != nil || len(rows) != 1 || rows[0]["success"] != "1" || nestedSawWrongSpec {
		t.Fatalf("Send = %v, %v, nestedLeaked=%v", rows, err, nestedSawWrongSpec)
	}
}

func TestCommandTracker_CorrelatedReturnCode(t *testing.T) {
	presignedSpec := &request.ResponseSpec{Correlated: &request.Correlation{
		Key: "return_code", Notifications: []string{"notify_presigned_urls"},
	}}
	uploadDoneSpec := &request.ResponseSpec{Correlated: &request.Correlation{
		Key: "return_code", Notifications: []string{"notify_s3ft_upload_done"}, EndsCommand: true,
	}}
	deleteSpec := &request.ResponseSpec{Correlated: &request.Correlation{
		Key: "return_code", Notifications: []string{"notify_s3ft_delete"}, EndsCommand: true,
	}}
	renameSpec := &request.ResponseSpec{Correlated: &request.Correlation{
		Key: "return_code", Notifications: []string{"notify_s3ft_rename"}, EndsCommand: true,
	}}

	t.Run("answer ahead of error", func(t *testing.T) {
		tr := newReadyCommandTracker()
		rc, done := tr.register(presignedSpec, "", false)
		tr.setCorrelation(rc, strconv.FormatUint(uint64(rc), 10))
		row := map[string]string{"return_code": strconv.FormatUint(uint64(rc), 10), "url": "u", "key": "/k"}
		tr.offerCorrelated("notify_presigned_urls", row)
		tr.resolve(rc, nil, 0)
		if got := receive(t, done); got.Err != nil || !reflect.DeepEqual(got.Data, []map[string]string{row}) {
			t.Errorf("result = %+v", got)
		}
	})

	t.Run("EndsCommand settles without error line", func(t *testing.T) {
		for name, tc := range map[string]struct {
			spec         *request.ResponseSpec
			notification string
		}{
			"upload_done": {uploadDoneSpec, "notify_s3ft_upload_done"},
			"delete":      {deleteSpec, "notify_s3ft_delete"},
			"rename":      {renameSpec, "notify_s3ft_rename"},
		} {
			tr := newReadyCommandTracker()
			rc, done := tr.register(tc.spec, "", false)
			tr.setCorrelation(rc, strconv.FormatUint(uint64(rc), 10))
			row := map[string]string{"success": "1", "return_code": strconv.FormatUint(uint64(rc), 10)}
			tr.offerCorrelated(tc.notification, row)
			if got := receive(t, done); got.Err != nil || !reflect.DeepEqual(got.Data, []map[string]string{row}) {
				t.Errorf("%s: result = %+v", name, got)
			}
		}
	})
}

func TestCommandTracker_EndsCommandErrorsAndRouting(t *testing.T) {
	deleteSpec := &request.ResponseSpec{Correlated: &request.Correlation{
		Key: "return_code", Notifications: []string{"notify_s3ft_delete"}, EndsCommand: true,
	}}

	t.Run("refused EndsCommand settles on server error", func(t *testing.T) {
		tr := newReadyCommandTracker()
		rc, done := tr.register(deleteSpec, "", false)
		tr.setCorrelation(rc, strconv.FormatUint(uint64(rc), 10))
		tr.resolve(rc, &teamspeak.ServerError{Code: errcode.PermissionsClientInsufficient}, 0)
		var serverErr *teamspeak.ServerError
		if got := receive(t, done); !errors.As(got.Err, &serverErr) {
			t.Errorf("result = %+v, want *ServerError", got)
		}
	})

	t.Run("concurrent return_code routing and ignoring unknown return_code", func(t *testing.T) {
		tr := newReadyCommandTracker()
		first, firstDone := tr.register(deleteSpec, "", false)
		second, secondDone := tr.register(deleteSpec, "", false)
		tr.setCorrelation(first, strconv.FormatUint(uint64(first), 10))
		tr.setCorrelation(second, strconv.FormatUint(uint64(second), 10))
		tr.offerCorrelated("notify_s3ft_delete", map[string]string{"success": "1", "return_code": "99999"})
		a := map[string]string{"success": "0", "return_code": strconv.FormatUint(uint64(second), 10)}
		b := map[string]string{"success": "1", "return_code": strconv.FormatUint(uint64(first), 10)}
		tr.offerCorrelated("notify_s3ft_delete", a)
		tr.offerCorrelated("notify_s3ft_delete", b)
		if got := receive(t, firstDone).Data; !reflect.DeepEqual(got, []map[string]string{b}) {
			t.Errorf("first = %v", got)
		}
		if got := receive(t, secondDone).Data; !reflect.DeepEqual(got, []map[string]string{a}) {
			t.Errorf("second = %v", got)
		}
	})
}
