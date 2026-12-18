package inventory

import (
	"reflect"
	"testing"
	"time"
	"unsafe"
)

// fillAll sets every field of v, exported or not, at every depth, to a value that is not zero: a string "x", a number 1, true, one
// element in a slice or map, a new value behind a pointer. A type met again below itself is left zero (no endless tree).
func fillAll(v reflect.Value, seen map[reflect.Type]bool) {
	if !v.CanSet() {
		v = reflect.NewAt(v.Type(), unsafe.Pointer(v.UnsafeAddr())).Elem() //nolint:gosec // a test fills unexported fields of its own package's types
	}
	t := v.Type()
	if t == reflect.TypeFor[time.Time]() {
		v.Set(reflect.ValueOf(time.Unix(1, 0)))
		return
	}
	switch t.Kind() {
	case reflect.String:
		v.SetString("x")
	case reflect.Bool:
		v.SetBool(true)
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		v.SetInt(1)
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		v.SetUint(1)
	case reflect.Float32, reflect.Float64:
		v.SetFloat(1)
	case reflect.Pointer:
		if seen[t.Elem()] {
			return
		}
		p := reflect.New(t.Elem())
		fillAll(p.Elem(), seen)
		v.Set(p)
	case reflect.Slice:
		if seen[t.Elem()] {
			return
		}
		s := reflect.MakeSlice(t, 1, 1)
		fillAll(s.Index(0), seen)
		v.Set(s)
	case reflect.Array:
		for i := range v.Len() {
			fillAll(v.Index(i), seen)
		}
	case reflect.Map:
		m := reflect.MakeMap(t)
		k, e := reflect.New(t.Key()).Elem(), reflect.New(t.Elem()).Elem()
		fillAll(k, seen)
		fillAll(e, seen)
		m.SetMapIndex(k, e)
		v.Set(m)
	case reflect.Struct:
		if seen[t] {
			return
		}
		seen[t] = true
		defer delete(seen, t)
		for i := range v.NumField() {
			fillAll(v.Field(i), seen)
		}
	}
}

// listRowNotCopied are the fields of a list row listPage leaves empty on purpose, with the reason.
var listRowNotCopied = map[string]string{
	"Services": "hides AssetCore.Services: the row sends service_count, the device page lists the services",
}

// listPage builds each row field by field from the device: a field added to the row that it forgets to copy is never sent, and no
// type check sees it (the row once lacked the applied identity; a row with the field and no copy fails the same way). With every
// field of the device filled, every field of its row is filled, but those listRowNotCopied names.
func TestListPageCopiesEveryRowField(t *testing.T) {
	t.Parallel()
	var d Device
	fillAll(reflect.ValueOf(&d).Elem(), map[reflect.Type]bool{})
	d.Origin = "manual"                // a hand-added device has a product
	d.Software[0].NotInstalled = false // that it runs
	page := listPage(DeviceList{Items: []Device{d}}, []string{"x"})
	row := reflect.ValueOf(page.Items[0])
	for i := range row.NumField() {
		f := row.Type().Field(i)
		_, skip := listRowNotCopied[f.Name]
		if zero := row.Field(i).IsZero(); zero != skip {
			if zero {
				t.Errorf("ListRow.%s is empty for a device with every field filled: listPage does not copy it", f.Name)
			} else {
				t.Errorf("ListRow.%s is listed in listRowNotCopied and is filled: take it off the list", f.Name)
			}
		}
	}
	for k, why := range listRowNotCopied {
		if _, ok := row.Type().FieldByName(k); !ok || why == "" {
			t.Errorf("listRowNotCopied %s: no such field of ListRow, or no reason", k)
		}
	}
}
