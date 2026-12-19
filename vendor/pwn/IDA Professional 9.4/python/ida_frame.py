"""Routines to manipulate function stack frames, stack variables, register variables and local labels.

The frame is represented as a structure::

  +------------------------------------------------+
  | function arguments                             |
  +------------------------------------------------+
  | return address (isn't stored in func_t)        |
  +------------------------------------------------+
  | saved registers (SI, DI, etc - func_t::frregs) |
  +------------------------------------------------+ <- typical BP
  |                                                |  |
  |                                                |  | func_t::fpd
  |                                                |  |
  |                                                | <- real BP
  | local variables (func_t::frsize)               |
  |                                                |
  |                                                |
  +------------------------------------------------+ <- SP

To access the structure of a function frame and stack variables, use:

* tinfo_t::get_func_frame(const func_t *pfn) (the preferred way)
* get_func_frame(tinfo_t *out, const func_t *pfn)
* tinfo_t::get_udt_details() gives info about stack variables: their type,
  names, offset, etc

.. tip::
   The `IDA Domain API <https://ida-domain.docs.hex-rays.com/>`_ simplifies
   common tasks and provides better type hints, while remaining fully compatible
   with IDAPython for advanced use cases.

   For function frame operations, see :mod:`ida_domain.functions`."""
from __future__ import annotations
from sys import version_info as _swig_python_version_info
if __package__ or '.' in __name__:
    from . import _ida_frame
else:
    import _ida_frame
try:
    import builtins as __builtin__
except ImportError:
    import __builtin__


def _swig_repr(self):
    try:
        strthis = 'proxy of ' + self.this.__repr__()
    except __builtin__.Exception:
        strthis = ''
    return '<%s.%s; %s >' % (self.__class__.__module__, self.__class__.
        __name__, strthis)


def _swig_setattr_nondynamic_instance_variable(set):

    def set_instance_attr(self, name, value):
        if name == 'this':
            set(self, name, value)
        elif name == 'thisown':
            self.this.own(value)
        elif hasattr(self, name) and isinstance(getattr(type(self), name),
            property):
            set(self, name, value)
        else:
            raise AttributeError('You cannot add instance attributes to %s' %
                self)
    return set_instance_attr


def _swig_setattr_nondynamic_class_variable(set):

    def set_class_attr(cls, name, value):
        if hasattr(cls, name) and not isinstance(getattr(cls, name), property):
            set(cls, name, value)
        else:
            raise AttributeError('You cannot add class attributes to %s' % cls)
    return set_class_attr


def _swig_add_metaclass(metaclass):
    """Class decorator for adding a metaclass to a SWIG wrapped class - a slimmed down version of six.add_metaclass"""

    def wrapper(cls):
        return metaclass(cls.__name__, cls.__bases__, cls.__dict__.copy())
    return wrapper


class _SwigNonDynamicMeta(type):
    """Meta class to enforce nondynamic attributes (no new attributes) for a class"""
    __setattr__ = _swig_setattr_nondynamic_class_variable(type.__setattr__)


import weakref
SWIG_PYTHON_LEGACY_BOOL = _ida_frame.SWIG_PYTHON_LEGACY_BOOL
from typing import Tuple, List, Union
import ida_idaapi
import ida_range


class stkpnts_template_t(object):
    thisown = property(lambda x: x.this.own(), lambda x, v: x.this.own(v),
        doc='The membership flag')
    __repr__ = _swig_repr

    def __init__(self, *args):
        _ida_frame.stkpnts_template_t_swiginit(self, _ida_frame.
            new_stkpnts_template_t(*args))
    __swig_destroy__ = _ida_frame.delete_stkpnts_template_t

    def push_back(self, *args) ->'stkpnt_t &':
        return _ida_frame.stkpnts_template_t_push_back(self, *args)

    def pop_back(self) ->None:
        return _ida_frame.stkpnts_template_t_pop_back(self)

    def size(self) ->int:
        return _ida_frame.stkpnts_template_t_size(self)

    def empty(self) ->bool:
        return _ida_frame.stkpnts_template_t_empty(self)

    def at(self, _idx: int) ->'stkpnt_t const &':
        return _ida_frame.stkpnts_template_t_at(self, _idx)

    def qclear(self) ->None:
        return _ida_frame.stkpnts_template_t_qclear(self)

    def clear(self) ->None:
        return _ida_frame.stkpnts_template_t_clear(self)

    def resize(self, *args) ->None:
        return _ida_frame.stkpnts_template_t_resize(self, *args)

    def grow(self, *args) ->None:
        return _ida_frame.stkpnts_template_t_grow(self, *args)

    def capacity(self) ->int:
        return _ida_frame.stkpnts_template_t_capacity(self)

    def reserve(self, cnt: int) ->None:
        return _ida_frame.stkpnts_template_t_reserve(self, cnt)

    def truncate(self) ->None:
        return _ida_frame.stkpnts_template_t_truncate(self)

    def swap(self, r: 'stkpnts_template_t') ->None:
        return _ida_frame.stkpnts_template_t_swap(self, r)

    def extract(self) ->'stkpnt_t *':
        return _ida_frame.stkpnts_template_t_extract(self)

    def inject(self, s: 'stkpnt_t', len: int) ->None:
        return _ida_frame.stkpnts_template_t_inject(self, s, len)

    def __eq__(self, r: 'stkpnts_template_t') ->bool:
        return _ida_frame.stkpnts_template_t___eq__(self, r)

    def __ne__(self, r: 'stkpnts_template_t') ->bool:
        return _ida_frame.stkpnts_template_t___ne__(self, r)

    def begin(self, *args) ->'qvector< stkpnt_t >::const_iterator':
        return _ida_frame.stkpnts_template_t_begin(self, *args)

    def end(self, *args) ->'qvector< stkpnt_t >::const_iterator':
        return _ida_frame.stkpnts_template_t_end(self, *args)

    def insert(self, it: 'stkpnt_t', x: 'stkpnt_t'
        ) ->'qvector< stkpnt_t >::iterator':
        return _ida_frame.stkpnts_template_t_insert(self, it, x)

    def erase(self, *args) ->'qvector< stkpnt_t >::iterator':
        return _ida_frame.stkpnts_template_t_erase(self, *args)

    def find(self, *args) ->'qvector< stkpnt_t >::const_iterator':
        return _ida_frame.stkpnts_template_t_find(self, *args)

    def has(self, x: 'stkpnt_t') ->bool:
        return _ida_frame.stkpnts_template_t_has(self, x)

    def add_unique(self, x: 'stkpnt_t') ->bool:
        return _ida_frame.stkpnts_template_t_add_unique(self, x)

    def _del(self, x: 'stkpnt_t') ->bool:
        return _ida_frame.stkpnts_template_t__del(self, x)

    def __len__(self) ->int:
        return _ida_frame.stkpnts_template_t___len__(self)

    def __getitem__(self, i: int) ->'stkpnt_t const &':
        return _ida_frame.stkpnts_template_t___getitem__(self, i)

    def __setitem__(self, i: int, v: 'stkpnt_t') ->None:
        return _ida_frame.stkpnts_template_t___setitem__(self, i, v)

    def append(self, x: 'stkpnt_t') ->None:
        return _ida_frame.stkpnts_template_t_append(self, x)

    def extend(self, x: 'stkpnts_template_t') ->None:
        return _ida_frame.stkpnts_template_t_extend(self, x)
    front = ida_idaapi._qvector_front
    back = ida_idaapi._qvector_back
    __iter__ = ida_idaapi._bounded_getitem_iterator


_ida_frame.stkpnts_template_t_swigregister(stkpnts_template_t)


class xreflist_t(object):
    thisown = property(lambda x: x.this.own(), lambda x, v: x.this.own(v),
        doc='The membership flag')
    __repr__ = _swig_repr

    def __init__(self, *args):
        _ida_frame.xreflist_t_swiginit(self, _ida_frame.new_xreflist_t(*args))
    __swig_destroy__ = _ida_frame.delete_xreflist_t

    def push_back(self, *args) ->'xreflist_entry_t &':
        return _ida_frame.xreflist_t_push_back(self, *args)

    def pop_back(self) ->None:
        return _ida_frame.xreflist_t_pop_back(self)

    def size(self) ->int:
        return _ida_frame.xreflist_t_size(self)

    def empty(self) ->bool:
        return _ida_frame.xreflist_t_empty(self)

    def at(self, _idx: int) ->'xreflist_entry_t const &':
        return _ida_frame.xreflist_t_at(self, _idx)

    def qclear(self) ->None:
        return _ida_frame.xreflist_t_qclear(self)

    def clear(self) ->None:
        return _ida_frame.xreflist_t_clear(self)

    def resize(self, *args) ->None:
        return _ida_frame.xreflist_t_resize(self, *args)

    def grow(self, *args) ->None:
        return _ida_frame.xreflist_t_grow(self, *args)

    def capacity(self) ->int:
        return _ida_frame.xreflist_t_capacity(self)

    def reserve(self, cnt: int) ->None:
        return _ida_frame.xreflist_t_reserve(self, cnt)

    def truncate(self) ->None:
        return _ida_frame.xreflist_t_truncate(self)

    def swap(self, r: 'xreflist_t') ->None:
        return _ida_frame.xreflist_t_swap(self, r)

    def extract(self) ->'xreflist_entry_t *':
        return _ida_frame.xreflist_t_extract(self)

    def inject(self, s: 'xreflist_entry_t', len: int) ->None:
        return _ida_frame.xreflist_t_inject(self, s, len)

    def __eq__(self, r: 'xreflist_t') ->bool:
        return _ida_frame.xreflist_t___eq__(self, r)

    def __ne__(self, r: 'xreflist_t') ->bool:
        return _ida_frame.xreflist_t___ne__(self, r)

    def begin(self, *args) ->'qvector< xreflist_entry_t >::const_iterator':
        return _ida_frame.xreflist_t_begin(self, *args)

    def end(self, *args) ->'qvector< xreflist_entry_t >::const_iterator':
        return _ida_frame.xreflist_t_end(self, *args)

    def insert(self, it: 'xreflist_entry_t', x: 'xreflist_entry_t'
        ) ->'qvector< xreflist_entry_t >::iterator':
        return _ida_frame.xreflist_t_insert(self, it, x)

    def erase(self, *args) ->'qvector< xreflist_entry_t >::iterator':
        return _ida_frame.xreflist_t_erase(self, *args)

    def find(self, *args) ->'qvector< xreflist_entry_t >::const_iterator':
        return _ida_frame.xreflist_t_find(self, *args)

    def has(self, x: 'xreflist_entry_t') ->bool:
        return _ida_frame.xreflist_t_has(self, x)

    def add_unique(self, x: 'xreflist_entry_t') ->bool:
        return _ida_frame.xreflist_t_add_unique(self, x)

    def _del(self, x: 'xreflist_entry_t') ->bool:
        return _ida_frame.xreflist_t__del(self, x)

    def __len__(self) ->int:
        return _ida_frame.xreflist_t___len__(self)

    def __getitem__(self, i: int) ->'xreflist_entry_t const &':
        return _ida_frame.xreflist_t___getitem__(self, i)

    def __setitem__(self, i: int, v: 'xreflist_entry_t') ->None:
        return _ida_frame.xreflist_t___setitem__(self, i, v)

    def append(self, x: 'xreflist_entry_t') ->None:
        return _ida_frame.xreflist_t_append(self, x)

    def extend(self, x: 'xreflist_t') ->None:
        return _ida_frame.xreflist_t_extend(self, x)
    front = ida_idaapi._qvector_front
    back = ida_idaapi._qvector_back
    __iter__ = ida_idaapi._bounded_getitem_iterator


_ida_frame.xreflist_t_swigregister(xreflist_t)


class regvars_t(object):
    thisown = property(lambda x: x.this.own(), lambda x, v: x.this.own(v),
        doc='The membership flag')
    __repr__ = _swig_repr

    def __init__(self, *args):
        _ida_frame.regvars_t_swiginit(self, _ida_frame.new_regvars_t(*args))
    __swig_destroy__ = _ida_frame.delete_regvars_t

    def push_back(self, *args) ->'regvar_t &':
        return _ida_frame.regvars_t_push_back(self, *args)

    def pop_back(self) ->None:
        return _ida_frame.regvars_t_pop_back(self)

    def size(self) ->int:
        return _ida_frame.regvars_t_size(self)

    def empty(self) ->bool:
        return _ida_frame.regvars_t_empty(self)

    def at(self, _idx: int) ->'regvar_t const &':
        return _ida_frame.regvars_t_at(self, _idx)

    def qclear(self) ->None:
        return _ida_frame.regvars_t_qclear(self)

    def clear(self) ->None:
        return _ida_frame.regvars_t_clear(self)

    def resize(self, *args) ->None:
        return _ida_frame.regvars_t_resize(self, *args)

    def grow(self, *args) ->None:
        return _ida_frame.regvars_t_grow(self, *args)

    def capacity(self) ->int:
        return _ida_frame.regvars_t_capacity(self)

    def reserve(self, cnt: int) ->None:
        return _ida_frame.regvars_t_reserve(self, cnt)

    def truncate(self) ->None:
        return _ida_frame.regvars_t_truncate(self)

    def swap(self, r: 'regvars_t') ->None:
        return _ida_frame.regvars_t_swap(self, r)

    def extract(self) ->'regvar_t *':
        return _ida_frame.regvars_t_extract(self)

    def inject(self, s: 'regvar_t', len: int) ->None:
        return _ida_frame.regvars_t_inject(self, s, len)

    def __eq__(self, r: 'regvars_t') ->bool:
        return _ida_frame.regvars_t___eq__(self, r)

    def __ne__(self, r: 'regvars_t') ->bool:
        return _ida_frame.regvars_t___ne__(self, r)

    def begin(self, *args) ->'qvector< regvar_t >::const_iterator':
        return _ida_frame.regvars_t_begin(self, *args)

    def end(self, *args) ->'qvector< regvar_t >::const_iterator':
        return _ida_frame.regvars_t_end(self, *args)

    def insert(self, it: 'regvar_t', x: 'regvar_t'
        ) ->'qvector< regvar_t >::iterator':
        return _ida_frame.regvars_t_insert(self, it, x)

    def erase(self, *args) ->'qvector< regvar_t >::iterator':
        return _ida_frame.regvars_t_erase(self, *args)

    def find(self, *args) ->'qvector< regvar_t >::const_iterator':
        return _ida_frame.regvars_t_find(self, *args)

    def has(self, x: 'regvar_t') ->bool:
        return _ida_frame.regvars_t_has(self, x)

    def add_unique(self, x: 'regvar_t') ->bool:
        return _ida_frame.regvars_t_add_unique(self, x)

    def _del(self, x: 'regvar_t') ->bool:
        return _ida_frame.regvars_t__del(self, x)

    def __len__(self) ->int:
        return _ida_frame.regvars_t___len__(self)

    def __getitem__(self, i: int) ->'regvar_t const &':
        return _ida_frame.regvars_t___getitem__(self, i)

    def __setitem__(self, i: int, v: 'regvar_t') ->None:
        return _ida_frame.regvars_t___setitem__(self, i, v)

    def append(self, x: 'regvar_t') ->None:
        return _ida_frame.regvars_t_append(self, x)

    def extend(self, x: 'regvars_t') ->None:
        return _ida_frame.regvars_t_extend(self, x)
    front = ida_idaapi._qvector_front
    back = ida_idaapi._qvector_back
    __iter__ = ida_idaapi._bounded_getitem_iterator


_ida_frame.regvars_t_swigregister(regvars_t)


class llabels_t(object):
    thisown = property(lambda x: x.this.own(), lambda x, v: x.this.own(v),
        doc='The membership flag')
    __repr__ = _swig_repr

    def __init__(self, *args):
        _ida_frame.llabels_t_swiginit(self, _ida_frame.new_llabels_t(*args))
    __swig_destroy__ = _ida_frame.delete_llabels_t

    def push_back(self, *args) ->'llabel_t &':
        return _ida_frame.llabels_t_push_back(self, *args)

    def pop_back(self) ->None:
        return _ida_frame.llabels_t_pop_back(self)

    def size(self) ->int:
        return _ida_frame.llabels_t_size(self)

    def empty(self) ->bool:
        return _ida_frame.llabels_t_empty(self)

    def at(self, _idx: int) ->'llabel_t const &':
        return _ida_frame.llabels_t_at(self, _idx)

    def qclear(self) ->None:
        return _ida_frame.llabels_t_qclear(self)

    def clear(self) ->None:
        return _ida_frame.llabels_t_clear(self)

    def resize(self, *args) ->None:
        return _ida_frame.llabels_t_resize(self, *args)

    def grow(self, *args) ->None:
        return _ida_frame.llabels_t_grow(self, *args)

    def capacity(self) ->int:
        return _ida_frame.llabels_t_capacity(self)

    def reserve(self, cnt: int) ->None:
        return _ida_frame.llabels_t_reserve(self, cnt)

    def truncate(self) ->None:
        return _ida_frame.llabels_t_truncate(self)

    def swap(self, r: 'llabels_t') ->None:
        return _ida_frame.llabels_t_swap(self, r)

    def extract(self) ->'llabel_t *':
        return _ida_frame.llabels_t_extract(self)

    def inject(self, s: 'llabel_t', len: int) ->None:
        return _ida_frame.llabels_t_inject(self, s, len)

    def __eq__(self, r: 'llabels_t') ->bool:
        return _ida_frame.llabels_t___eq__(self, r)

    def __ne__(self, r: 'llabels_t') ->bool:
        return _ida_frame.llabels_t___ne__(self, r)

    def begin(self, *args) ->'qvector< llabel_t >::const_iterator':
        return _ida_frame.llabels_t_begin(self, *args)

    def end(self, *args) ->'qvector< llabel_t >::const_iterator':
        return _ida_frame.llabels_t_end(self, *args)

    def insert(self, it: 'llabel_t', x: 'llabel_t'
        ) ->'qvector< llabel_t >::iterator':
        return _ida_frame.llabels_t_insert(self, it, x)

    def erase(self, *args) ->'qvector< llabel_t >::iterator':
        return _ida_frame.llabels_t_erase(self, *args)

    def find(self, *args) ->'qvector< llabel_t >::const_iterator':
        return _ida_frame.llabels_t_find(self, *args)

    def has(self, x: 'llabel_t') ->bool:
        return _ida_frame.llabels_t_has(self, x)

    def add_unique(self, x: 'llabel_t') ->bool:
        return _ida_frame.llabels_t_add_unique(self, x)

    def _del(self, x: 'llabel_t') ->bool:
        return _ida_frame.llabels_t__del(self, x)

    def __len__(self) ->int:
        return _ida_frame.llabels_t___len__(self)

    def __getitem__(self, i: int) ->'llabel_t const &':
        return _ida_frame.llabels_t___getitem__(self, i)

    def __setitem__(self, i: int, v: 'llabel_t') ->None:
        return _ida_frame.llabels_t___setitem__(self, i, v)

    def append(self, x: 'llabel_t') ->None:
        return _ida_frame.llabels_t_append(self, x)

    def extend(self, x: 'llabels_t') ->None:
        return _ida_frame.llabels_t_extend(self, x)
    front = ida_idaapi._qvector_front
    back = ida_idaapi._qvector_back
    __iter__ = ida_idaapi._bounded_getitem_iterator


_ida_frame.llabels_t_swigregister(llabels_t)


def is_funcarg_off(pfn: 'func_t const *', frameoff: int) ->bool:
    return _ida_frame.is_funcarg_off(pfn, frameoff)


def lvar_off(pfn: 'func_t const *', frameoff: int) ->int:
    return _ida_frame.lvar_off(pfn, frameoff)


def is_funcarg_off_ea(ea: ida_idaapi.ea_t, frameoff: int) ->bool:
    return _ida_frame.is_funcarg_off_ea(ea, frameoff)


def lvar_off_ea(ea: ida_idaapi.ea_t, frameoff: int) ->int:
    return _ida_frame.lvar_off_ea(ea, frameoff)


FRAME_UDM_NAME_R = _ida_frame.FRAME_UDM_NAME_R
FRAME_UDM_NAME_S = _ida_frame.FRAME_UDM_NAME_S


class stkpnt_t(object):
    thisown = property(lambda x: x.this.own(), lambda x, v: x.this.own(v),
        doc='The membership flag')
    __repr__ = _swig_repr
    ea: ida_idaapi.ea_t = property(_ida_frame.stkpnt_t_ea_get, _ida_frame.
        stkpnt_t_ea_set)
    spd: int = property(_ida_frame.stkpnt_t_spd_get, _ida_frame.
        stkpnt_t_spd_set)

    def __eq__(self, r: 'stkpnt_t') ->bool:
        return _ida_frame.stkpnt_t___eq__(self, r)

    def __ne__(self, r: 'stkpnt_t') ->bool:
        return _ida_frame.stkpnt_t___ne__(self, r)

    def __lt__(self, r: 'stkpnt_t') ->bool:
        return _ida_frame.stkpnt_t___lt__(self, r)

    def __gt__(self, r: 'stkpnt_t') ->bool:
        return _ida_frame.stkpnt_t___gt__(self, r)

    def __le__(self, r: 'stkpnt_t') ->bool:
        return _ida_frame.stkpnt_t___le__(self, r)

    def __ge__(self, r: 'stkpnt_t') ->bool:
        return _ida_frame.stkpnt_t___ge__(self, r)

    def compare(self, r: 'stkpnt_t') ->int:
        return _ida_frame.stkpnt_t_compare(self, r)

    def __init__(self):
        _ida_frame.stkpnt_t_swiginit(self, _ida_frame.new_stkpnt_t())
    __swig_destroy__ = _ida_frame.delete_stkpnt_t


_ida_frame.stkpnt_t_swigregister(stkpnt_t)


class stkpnts_t(stkpnts_template_t):
    thisown = property(lambda x: x.this.own(), lambda x, v: x.this.own(v),
        doc='The membership flag')
    __repr__ = _swig_repr

    def __eq__(self, r: 'stkpnts_t') ->bool:
        return _ida_frame.stkpnts_t___eq__(self, r)

    def __ne__(self, r: 'stkpnts_t') ->bool:
        return _ida_frame.stkpnts_t___ne__(self, r)

    def __lt__(self, r: 'stkpnts_t') ->bool:
        return _ida_frame.stkpnts_t___lt__(self, r)

    def __gt__(self, r: 'stkpnts_t') ->bool:
        return _ida_frame.stkpnts_t___gt__(self, r)

    def __le__(self, r: 'stkpnts_t') ->bool:
        return _ida_frame.stkpnts_t___le__(self, r)

    def __ge__(self, r: 'stkpnts_t') ->bool:
        return _ida_frame.stkpnts_t___ge__(self, r)

    def compare(self, r: 'stkpnts_t') ->int:
        return _ida_frame.stkpnts_t_compare(self, r)

    def __init__(self):
        _ida_frame.stkpnts_t_swiginit(self, _ida_frame.new_stkpnts_t())
    __swig_destroy__ = _ida_frame.delete_stkpnts_t


_ida_frame.stkpnts_t_swigregister(stkpnts_t)


class llabel_t(object):
    thisown = property(lambda x: x.this.own(), lambda x, v: x.this.own(v),
        doc='The membership flag')
    __repr__ = _swig_repr
    ea: ida_idaapi.ea_t = property(_ida_frame.llabel_t_ea_get, _ida_frame.
        llabel_t_ea_set)
    """linear address
"""
    name: str = property(_ida_frame.llabel_t_name_get, _ida_frame.
        llabel_t_name_set)
    """label name
"""

    def __eq__(self, r: 'llabel_t') ->bool:
        return _ida_frame.llabel_t___eq__(self, r)

    def __ne__(self, r: 'llabel_t') ->bool:
        return _ida_frame.llabel_t___ne__(self, r)

    def __lt__(self, r: 'llabel_t') ->bool:
        return _ida_frame.llabel_t___lt__(self, r)

    def __gt__(self, r: 'llabel_t') ->bool:
        return _ida_frame.llabel_t___gt__(self, r)

    def __le__(self, r: 'llabel_t') ->bool:
        return _ida_frame.llabel_t___le__(self, r)

    def __ge__(self, r: 'llabel_t') ->bool:
        return _ida_frame.llabel_t___ge__(self, r)

    def compare(self, r: 'llabel_t') ->int:
        return _ida_frame.llabel_t_compare(self, r)

    def __init__(self):
        _ida_frame.llabel_t_swiginit(self, _ida_frame.new_llabel_t())
    __swig_destroy__ = _ida_frame.delete_llabel_t


_ida_frame.llabel_t_swigregister(llabel_t)


def add_frame(pfn: 'func_t *', frsize: int, frregs: 'ushort', argsize:
    'asize_t') ->bool:
    """Add function frame.

:param pfn: pointer to function structure
:param frsize: size of function local variables
:param frregs: size of saved registers
:param argsize: size of function arguments range which will be purged upon return. this parameter is used for __stdcall and __pascal calling conventions. for other calling conventions please pass 0.
:returns: 1: ok
:returns: 0: failed (no function, frame already exists)"""
    return _ida_frame.add_frame(pfn, frsize, frregs, argsize)


def del_frame(pfn: 'func_t *') ->bool:
    """Delete a function frame.

:param pfn: pointer to function structure
:returns: success"""
    return _ida_frame.del_frame(pfn)


def set_frame_size(pfn: 'func_t *', frsize: 'asize_t', frregs: 'ushort',
    argsize: 'asize_t') ->bool:
    """Set size of function frame.

:param pfn: pointer to function structure
:param frsize: size of function local variables
:param frregs: size of saved registers
:param argsize: size of function arguments that will be purged from the stack upon return
:returns: success"""
    return _ida_frame.set_frame_size(pfn, frsize, frregs, argsize)


def get_frame_size(pfn: 'func_t const *') ->'asize_t':
    """Get full size of a function frame.

:param pfn: pointer to function structure, may be nullptr
:returns: size of frame in bytes or zero"""
    return _ida_frame.get_frame_size(pfn)


def get_frame_retsize(pfn: 'func_t const *') ->int:
    """Get size of function return address.

:param pfn: pointer to function structure, can't be nullptr"""
    return _ida_frame.get_frame_retsize(pfn)


FPC_ARGS = _ida_frame.FPC_ARGS
FPC_RETADDR = _ida_frame.FPC_RETADDR
FPC_SAVREGS = _ida_frame.FPC_SAVREGS
FPC_LVARS = _ida_frame.FPC_LVARS


def get_frame_part(range: 'range_t', pfn: 'func_t const *', part:
    'frame_part_t') ->None:
    """Get offsets of the frame part in the frame.

:param range: pointer to the output buffer with the frame part start/end(exclusive) offsets, can't be nullptr
:param pfn: pointer to function structure, can't be nullptr
:param part: frame part"""
    return _ida_frame.get_frame_part(range, pfn, part)


def get_func_frame(out: 'tinfo_t', pfn: 'func_t const *') ->bool:
    """Get type of function frame

:param out: type info
:param pfn: pointer to function structure
:returns: success"""
    return _ida_frame.get_func_frame(out, pfn)


def soff_to_fpoff(pfn: 'func_t *', soff: int) ->int:
    """Convert struct offsets into fp-relative offsets.
"""
    return _ida_frame.soff_to_fpoff(pfn, soff)


def update_fpd(pfn: 'func_t *', fpd: 'asize_t') ->bool:
    """Update frame pointer delta.

:param pfn: pointer to function structure
:param fpd: new fpd value. cannot be bigger than the local variable range size.
:returns: success"""
    return _ida_frame.update_fpd(pfn, fpd)


def set_purged(ea: ida_idaapi.ea_t, nbytes: int, override_old_value: bool
    ) ->bool:
    """Set the number of purged bytes for a function or data item (funcptr). This function will update the database and plan to reanalyze items referencing the specified address. It works only for processors with PR_PURGING bit in 16 and 32 bit modes. 
        
:param ea: address of the function of item
:param nbytes: number of purged bytes
:param override_old_value: may overwrite old information about purged bytes
:returns: success"""
    return _ida_frame.set_purged(ea, nbytes, override_old_value)


STKVAR_VALID_SIZE = _ida_frame.STKVAR_VALID_SIZE
"""x.dtype contains correct variable type (for insns like 'lea' this bit must be off). In general, dr_O references do not allow to determine the variable size 
        """
STKVAR_KEEP_EXISTING = _ida_frame.STKVAR_KEEP_EXISTING
"""if a stack variable for this operand already exists then we do not create a new variable 
        """


def define_stkvar(pfn: 'func_t *', name: str, off: int, tif: 'tinfo_t',
    repr: 'value_repr_t'=None) ->bool:
    """Define/redefine a stack variable.

:param pfn: pointer to function
:param name: variable name, nullptr means autogenerate a name
:param off: offset of the stack variable in the frame. negative values denote local variables, positive - function arguments.
:param tif: variable type
:param repr: variable representation
:returns: success"""
    return _ida_frame.define_stkvar(pfn, name, off, tif, repr)


def add_frame_member(pfn: 'func_t const *', name: str, offset: int, tif:
    'tinfo_t', repr: 'value_repr_t'=None, etf_flags: 'uint'=0) ->bool:
    """Add member to the frame type

:param pfn: pointer to function
:param name: variable name, nullptr means autogenerate a name
:param offset: member offset in the frame structure, in bytes
:param tif: variable type
:param repr: variable representation
:returns: success"""
    return _ida_frame.add_frame_member(pfn, name, offset, tif, repr, etf_flags)


def is_anonymous_member_name(name: str) ->bool:
    """Is member name prefixed with "anonymous"?
"""
    return _ida_frame.is_anonymous_member_name(name)


def is_dummy_member_name(name: str) ->bool:
    """Is member name an auto-generated name?
"""
    return _ida_frame.is_dummy_member_name(name)


def is_special_frame_member(tid: 'tid_t') ->bool:
    """Is stkvar with TID the return address slot or the saved registers slot ? 
        
:param tid: frame member type id return address or saved registers member?"""
    return _ida_frame.is_special_frame_member(tid)


def set_frame_member_type(pfn: 'func_t const *', offset: int, tif:
    'tinfo_t', repr: 'value_repr_t'=None, etf_flags: 'uint'=0) ->bool:
    """Change type of the frame member

:param pfn: pointer to function
:param offset: member offset in the frame structure, in bytes
:param tif: variable type
:param repr: variable representation
:returns: success"""
    return _ida_frame.set_frame_member_type(pfn, offset, tif, repr, etf_flags)


def delete_frame_members(pfn: 'func_t const *', start_offset: int,
    end_offset: int) ->bool:
    """Delete frame members

:param pfn: pointer to function
:param start_offset: member offset to start deletion from, in bytes
:param end_offset: member offset which not included in the deletion, in bytes
:returns: success"""
    return _ida_frame.delete_frame_members(pfn, start_offset, end_offset)


def build_stkvar_name(pfn: 'func_t const *', v: int) ->Union[str, None]:
    """Build automatic stack variable name.

:param pfn: pointer to function (can't be nullptr!)
:param v: value of variable offset
:returns: length of stack variable name or -1"""
    return _ida_frame.build_stkvar_name(pfn, v)


def calc_stkvar_struc_offset(pfn: 'func_t *', insn: 'insn_t const &', n: int
    ) ->ida_idaapi.ea_t:
    """Calculate offset of stack variable in the frame structure.

:param pfn: pointer to function (cannot be nullptr)
:param insn: the instruction
:param n: 0..#UA_MAXOP-1 operand number -1 if error, return BADADDR
:returns: BADADDR if some error (issue a warning if stack frame is bad)"""
    return _ida_frame.calc_stkvar_struc_offset(pfn, insn, n)


def calc_frame_offset(pfn: 'func_t *', off: int, insn: 'insn_t const *'=
    None, op: 'op_t const *'=None) ->int:
    """Calculate the offset of stack variable in the frame.

:param pfn: pointer to function (cannot be nullptr)
:param off: the offset relative to stack pointer or frame pointer
:param insn: the instruction
:param op: the operand
:returns: the offset in the frame"""
    return _ida_frame.calc_frame_offset(pfn, off, insn, op)


def regvar_t__compare(l: 'regvar_t', r: 'regvar_t') ->int:
    return _ida_frame.regvar_t__compare(l, r)


def free_regvar(v: 'regvar_t') ->None:
    return _ida_frame.free_regvar(v)


class regvar_t(ida_range.range_t):
    thisown = property(lambda x: x.this.own(), lambda x, v: x.this.own(v),
        doc='The membership flag')
    __repr__ = _swig_repr
    canon: 'char *' = property(_ida_frame.regvar_t_canon_get, _ida_frame.
        regvar_t_canon_set)
    """canonical register name (case-insensitive)
"""
    user: 'char *' = property(_ida_frame.regvar_t_user_get, _ida_frame.
        regvar_t_user_set)
    """user-defined register name
"""
    cmt: 'char *' = property(_ida_frame.regvar_t_cmt_get, _ida_frame.
        regvar_t_cmt_set)
    """comment to appear near definition
"""

    def __init__(self, *args):
        _ida_frame.regvar_t_swiginit(self, _ida_frame.new_regvar_t(*args))
    __swig_destroy__ = _ida_frame.delete_regvar_t

    def swap(self, r: 'regvar_t') ->None:
        return _ida_frame.regvar_t_swap(self, r)

    def __eq__(self, r: 'regvar_t') ->bool:
        return _ida_frame.regvar_t___eq__(self, r)

    def __ne__(self, r: 'regvar_t') ->bool:
        return _ida_frame.regvar_t___ne__(self, r)

    def __lt__(self, r: 'regvar_t') ->bool:
        return _ida_frame.regvar_t___lt__(self, r)

    def __gt__(self, r: 'regvar_t') ->bool:
        return _ida_frame.regvar_t___gt__(self, r)

    def __le__(self, r: 'regvar_t') ->bool:
        return _ida_frame.regvar_t___le__(self, r)

    def __ge__(self, r: 'regvar_t') ->bool:
        return _ida_frame.regvar_t___ge__(self, r)

    def compare(self, r: 'regvar_t') ->int:
        return _ida_frame.regvar_t_compare(self, r)


_ida_frame.regvar_t_swigregister(regvar_t)


def add_regvar(pfn: 'func_t *', ea1: ida_idaapi.ea_t, ea2: ida_idaapi.ea_t,
    canon: str, user: str, cmt: str) ->int:
    """Define a register variable.

:param pfn: function in which the definition will be created
:param ea1: range of addresses within the function where the definition will be used
:param ea2: range of addresses within the function where the definition will be used
:param canon: name of a general register
:param user: user-defined name for the register
:param cmt: comment for the definition
:returns: Register variable error codes"""
    return _ida_frame.add_regvar(pfn, ea1, ea2, canon, user, cmt)


def find_regvar(*args) ->'regvar_t *':
    """This function has the following signatures:

    0. find_regvar(pfn: func_t *, ea1: ida_idaapi.ea_t, ea2: ida_idaapi.ea_t, canon: str, user: str) -> DEPRECATED regvar_t *
    1. find_regvar(pfn: func_t *, ea: ida_idaapi.ea_t, canon: str) -> DEPRECATED regvar_t *

# 0: find_regvar(pfn: func_t *, ea1: ida_idaapi.ea_t, ea2: ida_idaapi.ea_t, canon: str, user: str) -> DEPRECATED regvar_t *

Find a register variable definition (powerful version).

:returns: nullptr-not found, otherwise ptr to regvar_t

# 1: find_regvar(pfn: func_t *, ea: ida_idaapi.ea_t, canon: str) -> DEPRECATED regvar_t *

Find a register variable definition.

:returns: nullptr-not found, otherwise ptr to regvar_t
"""
    return _ida_frame.find_regvar(*args)


def rename_regvar(pfn: 'func_t *', v: 'regvar_t', user: str) ->int:
    """Rename a register variable.

:param pfn: function in question
:param v: variable to rename
:param user: new user-defined name for the register
:returns: Register variable error codes"""
    return _ida_frame.rename_regvar(pfn, v, user)


def set_regvar_cmt(pfn: 'func_t *', v: 'regvar_t', cmt: str) ->int:
    """Set comment for a register variable.

:param pfn: function in question
:param v: variable to rename
:param cmt: new comment
:returns: Register variable error codes"""
    return _ida_frame.set_regvar_cmt(pfn, v, cmt)


def del_regvar(pfn: 'func_t *', ea1: ida_idaapi.ea_t, ea2: ida_idaapi.ea_t,
    canon: str) ->int:
    """Delete a register variable definition.

:param pfn: function in question
:param ea1: range of addresses within the function where the definition holds
:param ea2: range of addresses within the function where the definition holds
:param canon: name of a general register
:returns: Register variable error codes"""
    return _ida_frame.del_regvar(pfn, ea1, ea2, canon)


def add_auto_stkpnt(pfn: 'func_t *', ea: ida_idaapi.ea_t, delta: int) ->bool:
    """Add automatic SP register change point.

:param pfn: pointer to the function. may be nullptr.
:param ea: linear address where SP changes. usually this is the end of the instruction which modifies the stack pointer ( insn_t::ea+ insn_t::size)
:param delta: difference between old and new values of SP
:returns: success"""
    return _ida_frame.add_auto_stkpnt(pfn, ea, delta)


def add_user_stkpnt(ea: ida_idaapi.ea_t, delta: int) ->bool:
    """Add user-defined SP register change point. 
        
:param ea: linear address where SP changes
:param delta: difference between old and new values of SP
:returns: success"""
    return _ida_frame.add_user_stkpnt(ea, delta)


def del_stkpnt(pfn: 'func_t *', ea: ida_idaapi.ea_t) ->bool:
    """Delete SP register change point.

:param pfn: pointer to the function. may be nullptr.
:param ea: linear address
:returns: success"""
    return _ida_frame.del_stkpnt(pfn, ea)


def get_spd(pfn: 'func_t *', ea: ida_idaapi.ea_t) ->int:
    """Get difference between the initial and current values of ESP.

:param pfn: pointer to the function. may be nullptr.
:param ea: linear address of the instruction
:returns: 0 or the difference, usually a negative number. returns the sp-diff before executing the instruction."""
    return _ida_frame.get_spd(pfn, ea)


def get_effective_spd(pfn: 'func_t *', ea: ida_idaapi.ea_t) ->int:
    """Get effective difference between the initial and current values of ESP.

:param pfn: pointer to the function. may be nullptr.
:param ea: linear address
:returns: 0 or the difference, usually a negative number"""
    return _ida_frame.get_effective_spd(pfn, ea)


def get_sp_delta(pfn: 'func_t *', ea: ida_idaapi.ea_t) ->int:
    """Get modification of SP made at the specified location

:param pfn: pointer to the function. may be nullptr.
:param ea: linear address
:returns: 0 if the specified location doesn't contain a SP change point. otherwise return delta of SP modification."""
    return _ida_frame.get_sp_delta(pfn, ea)


def set_auto_spd(pfn: 'func_t *', ea: ida_idaapi.ea_t, new_spd: int) ->bool:
    """Add such an automatic SP register change point so that at EA the new cumulative SP delta (that is, the difference between the initial and current values of SP) would be equal to NEW_SPD.

:param pfn: pointer to the function. may be nullptr.
:param ea: linear address of the instruction
:param new_spd: new value of the cumulative SP delta
:returns: success"""
    return _ida_frame.set_auto_spd(pfn, ea, new_spd)


def recalc_spd(cur_ea: ida_idaapi.ea_t) ->bool:
    """Recalculate SP delta for an instruction that stops execution. The next instruction is not reached from the current instruction. We need to recalculate SP for the next instruction.
This function will create a new automatic SP register change point if necessary. It should be called from the emulator (emu.cpp) when auto_state == AU_USED if the current instruction doesn't pass the execution flow to the next instruction. 
        
:param cur_ea: linear address of the current instruction
:returns: 1: new stkpnt is added
:returns: 0: nothing is changed"""
    return _ida_frame.recalc_spd(cur_ea)


def recalc_spd_for_basic_block(pfn: 'func_t *', cur_ea: ida_idaapi.ea_t
    ) ->bool:
    """Recalculate SP delta for the current instruction.

if ( may_trace_sp() && pfn != nullptr )
  if ( !recalc_spd_for_basic_block(pfn, insn.ea) )
    trace_sp(pfn, insn);

where trace_sp() is a typical name for a function that emulates the SP change of an instruction.

:param pfn: pointer to the function
:param cur_ea: linear address of the current instruction
:returns: true: the cumulative SP delta is set
:returns: false: the instruction at CUR_EA passes flow to the next instruction. SP delta must be set as a result of emulating the current instruction."""
    return _ida_frame.recalc_spd_for_basic_block(pfn, cur_ea)


class xreflist_entry_t(object):
    thisown = property(lambda x: x.this.own(), lambda x, v: x.this.own(v),
        doc='The membership flag')
    __repr__ = _swig_repr
    ea: ida_idaapi.ea_t = property(_ida_frame.xreflist_entry_t_ea_get,
        _ida_frame.xreflist_entry_t_ea_set)
    """Location of the insn referencing the stack frame member.
"""
    opnum: 'uchar' = property(_ida_frame.xreflist_entry_t_opnum_get,
        _ida_frame.xreflist_entry_t_opnum_set)
    """Number of the operand of that instruction.
"""
    type: 'uchar' = property(_ida_frame.xreflist_entry_t_type_get,
        _ida_frame.xreflist_entry_t_type_set)
    """The type of xref (cref_t & dref_t).
"""

    def __eq__(self, r: 'xreflist_entry_t') ->bool:
        return _ida_frame.xreflist_entry_t___eq__(self, r)

    def __ne__(self, r: 'xreflist_entry_t') ->bool:
        return _ida_frame.xreflist_entry_t___ne__(self, r)

    def __lt__(self, r: 'xreflist_entry_t') ->bool:
        return _ida_frame.xreflist_entry_t___lt__(self, r)

    def __gt__(self, r: 'xreflist_entry_t') ->bool:
        return _ida_frame.xreflist_entry_t___gt__(self, r)

    def __le__(self, r: 'xreflist_entry_t') ->bool:
        return _ida_frame.xreflist_entry_t___le__(self, r)

    def __ge__(self, r: 'xreflist_entry_t') ->bool:
        return _ida_frame.xreflist_entry_t___ge__(self, r)

    def compare(self, r: 'xreflist_entry_t') ->int:
        return _ida_frame.xreflist_entry_t_compare(self, r)

    def __init__(self):
        _ida_frame.xreflist_entry_t_swiginit(self, _ida_frame.
            new_xreflist_entry_t())
    __swig_destroy__ = _ida_frame.delete_xreflist_entry_t


_ida_frame.xreflist_entry_t_swigregister(xreflist_entry_t)


def build_stkvar_xrefs(out: 'xreflist_t', pfn: 'func_t *', start_offset:
    int, end_offset: int) ->None:
    """Fill 'out' with a list of all the xrefs made from function 'pfn' to specified range of the pfn's stack frame.

:param out: the list of xrefs to fill.
:param pfn: the function to scan.
:param start_offset: start frame structure offset, in bytes
:param end_offset: end frame structure offset, in bytes"""
    return _ida_frame.build_stkvar_xrefs(out, pfn, start_offset, end_offset)


def add_frame_ea(func_ea: ida_idaapi.ea_t, frsize: int, frregs: 'ushort',
    argsize: 'asize_t') ->bool:
    """Add function frame. 
        
:param func_ea: any address of the function
:param frsize: size of function local variables
:param frregs: size of saved registers
:param argsize: size of function arguments range which will be purged upon return. this parameter is used for __stdcall and __pascal calling conventions. for other calling conventions please pass 0.
:returns: 1: ok
:returns: 0: failed (no function at func_ea, frame already exists)"""
    return _ida_frame.add_frame_ea(func_ea, frsize, frregs, argsize)


def del_frame_ea(func_ea: ida_idaapi.ea_t) ->bool:
    """Delete a function frame. 
        
:param func_ea: any address of the function
:returns: success"""
    return _ida_frame.del_frame_ea(func_ea)


def set_frame_size_ea(func_ea: ida_idaapi.ea_t, frsize: 'asize_t', frregs:
    'ushort', argsize: 'asize_t') ->bool:
    """Set size of function frame. 
        
:param func_ea: any address of the function
:param frsize: size of function local variables
:param frregs: size of saved registers
:param argsize: size of function arguments that will be purged from the stack upon return
:returns: success"""
    return _ida_frame.set_frame_size_ea(func_ea, frsize, frregs, argsize)


def get_frame_size_ea(func_ea: ida_idaapi.ea_t) ->'asize_t':
    """Get full size of a function frame. This function takes into account size of local variables + size of saved registers + size of return address + number of purged bytes. 
        
:param func_ea: any address of the function
:returns: size of frame in bytes or zero"""
    return _ida_frame.get_frame_size_ea(func_ea)


def get_frame_retsize_ea(func_ea: ida_idaapi.ea_t) ->int:
    """Get size of function return address. 
        
:param func_ea: any address of the function
:returns: return address size or 0"""
    return _ida_frame.get_frame_retsize_ea(func_ea)


def get_frame_part_ea(range: 'range_t', func_ea: ida_idaapi.ea_t, part:
    'frame_part_t') ->bool:
    """Get offsets of the frame part in the frame. 
        
:param range: pointer to the output buffer with the frame part start/end(exclusive) offsets, can't be nullptr
:param func_ea: any address of the function
:param part: frame part
:returns: false if no function at func_ea"""
    return _ida_frame.get_frame_part_ea(range, func_ea, part)


def frame_off_args_ea(func_ea: ida_idaapi.ea_t) ->ida_idaapi.ea_t:
    """Get starting address of arguments section 
        
:param func_ea: any address of the function
:returns: offset in frame or BADADDR on failure"""
    return _ida_frame.frame_off_args_ea(func_ea)


def frame_off_retaddr_ea(func_ea: ida_idaapi.ea_t) ->ida_idaapi.ea_t:
    """Get starting address of return address section 
        
:param func_ea: any address of the function
:returns: offset in frame or BADADDR on failure"""
    return _ida_frame.frame_off_retaddr_ea(func_ea)


def frame_off_savregs_ea(func_ea: ida_idaapi.ea_t) ->ida_idaapi.ea_t:
    """Get starting address of saved registers section 
        
:param func_ea: any address of the function
:returns: offset in frame or BADADDR on failure"""
    return _ida_frame.frame_off_savregs_ea(func_ea)


def frame_off_lvars_ea(func_ea: ida_idaapi.ea_t) ->ida_idaapi.ea_t:
    """Get start address of local variables section 
        
:param func_ea: any address of the function
:returns: offset in frame or BADADDR on failure"""
    return _ida_frame.frame_off_lvars_ea(func_ea)


def frame_off_args(pfn: 'func_t const *') ->ida_idaapi.ea_t:
    """Get starting address of arguments section
"""
    return _ida_frame.frame_off_args(pfn)


def frame_off_retaddr(pfn: 'func_t const *') ->ida_idaapi.ea_t:
    """Get starting address of return address section
"""
    return _ida_frame.frame_off_retaddr(pfn)


def frame_off_savregs(pfn: 'func_t const *') ->ida_idaapi.ea_t:
    """Get starting address of saved registers section
"""
    return _ida_frame.frame_off_savregs(pfn)


def frame_off_lvars(pfn: 'func_t const *') ->ida_idaapi.ea_t:
    """Get start address of local variables section
"""
    return _ida_frame.frame_off_lvars(pfn)


def get_func_frame_ea(out: 'tinfo_t', func_ea: ida_idaapi.ea_t) ->bool:
    """Get type of function frame 
        
:param out: type info
:param func_ea: any address of the function
:returns: success"""
    return _ida_frame.get_func_frame_ea(out, func_ea)


def soff_to_fpoff_ea(func_ea: ida_idaapi.ea_t, soff: int) ->int:
    """Convert struct offsets into fp-relative offsets. 
        
:param func_ea: any address of the function
:param soff: struct offset
:returns: fp-relative offset, or soff if no function at func_ea"""
    return _ida_frame.soff_to_fpoff_ea(func_ea, soff)


def update_fpd_ea(func_ea: ida_idaapi.ea_t, fpd: 'asize_t') ->bool:
    """Update frame pointer delta. 
        
:param func_ea: any address of the function
:param fpd: new fpd value. cannot be bigger than the local variable range size.
:returns: success"""
    return _ida_frame.update_fpd_ea(func_ea, fpd)


def define_stkvar_ea(func_ea: ida_idaapi.ea_t, name: str, off: int, tif:
    'tinfo_t', repr: 'value_repr_t'=None) ->bool:
    """Define/redefine a stack variable. 
        
:param func_ea: any address of the function
:param name: variable name, nullptr means autogenerate a name
:param off: offset of the stack variable in the frame. negative values denote local variables, positive - function arguments.
:param tif: variable type
:param repr: variable representation
:returns: success"""
    return _ida_frame.define_stkvar_ea(func_ea, name, off, tif, repr)


def add_frame_member_ea(func_ea: ida_idaapi.ea_t, name: str, offset: int,
    tif: 'tinfo_t', repr: 'value_repr_t'=None, etf_flags: 'uint'=0) ->bool:
    """Add member to the frame type 
        
:param func_ea: any address of the function
:param name: variable name, nullptr means autogenerate a name
:param offset: member offset in the frame structure, in bytes
:param tif: variable type
:param repr: variable representation
:returns: success"""
    return _ida_frame.add_frame_member_ea(func_ea, name, offset, tif, repr,
        etf_flags)


def set_frame_member_type_ea(func_ea: ida_idaapi.ea_t, offset: int, tif:
    'tinfo_t', repr: 'value_repr_t'=None, etf_flags: 'uint'=0) ->bool:
    """Change type of the frame member 
        
:param func_ea: any address of the function
:param offset: member offset in the frame structure, in bytes
:param tif: variable type
:param repr: variable representation
:returns: success"""
    return _ida_frame.set_frame_member_type_ea(func_ea, offset, tif, repr,
        etf_flags)


def delete_frame_members_ea(func_ea: ida_idaapi.ea_t, start_offset: int,
    end_offset: int) ->bool:
    """Delete frame members 
        
:param func_ea: any address of the function
:param start_offset: member offset to start deletion from, in bytes
:param end_offset: member offset which not included in the deletion, in bytes
:returns: success"""
    return _ida_frame.delete_frame_members_ea(func_ea, start_offset, end_offset
        )


def build_stkvar_name_ea(func_ea: ida_idaapi.ea_t, v: int) ->Union[str, None]:
    """Build automatic stack variable name. 
        
:param func_ea: any address of the function
:param v: value of variable offset
:returns: length of stack variable name or -1"""
    return _ida_frame.build_stkvar_name_ea(func_ea, v)


def calc_stkvar_struc_offset_ea(func_ea: ida_idaapi.ea_t, insn:
    'insn_t const &', n: int) ->ida_idaapi.ea_t:
    """Calculate offset of stack variable in the frame structure. 
        
:param func_ea: any address of the function
:param insn: the instruction
:param n: 0..#UA_MAXOP-1 operand number -1 if error, return BADADDR
:returns: BADADDR if some error (issue a warning if stack frame is bad)"""
    return _ida_frame.calc_stkvar_struc_offset_ea(func_ea, insn, n)


def calc_frame_offset_ea(func_ea: ida_idaapi.ea_t, off: int, insn:
    'insn_t const *'=None, op: 'op_t const *'=None) ->int:
    """Calculate the offset of stack variable in the frame. 
        
:param func_ea: any address of the function
:param off: the offset relative to stack pointer or frame pointer
:param insn: the instruction
:param op: the operand
:returns: the offset in the frame"""
    return _ida_frame.calc_frame_offset_ea(func_ea, off, insn, op)


def delete_wrong_frame_info_ea(func_ea: ida_idaapi.ea_t, should_reanalyze:
    'bool (*)(insn_t const &)') ->int:
    """Find and delete wrong frame info. Namely, we delete:
* unreferenced stack variable definitions
* references to dead stack variables (i.e. operands displayed in red) these operands will be untyped and most likely displayed in hex.


We also plan to reanalyze instruction with the stack frame references 
        
:param func_ea: any address of the function
:param should_reanalyze: callback to determine which instructions to reanalyze
:returns: number of deleted definitions or -1 if no function"""
    return _ida_frame.delete_wrong_frame_info_ea(func_ea, should_reanalyze)


def build_stkvar_xrefs_ea(out: 'xreflist_t', func_ea: ida_idaapi.ea_t,
    start_offset: int, end_offset: int) ->None:
    """Fill 'out' with a list of all the xrefs from a function to the specified range of the function's stack frame. 
        
:param out: the list of xrefs to fill
:param func_ea: any address of the function
:param start_offset: start frame structure offset, in bytes
:param end_offset: end frame structure offset, in bytes"""
    return _ida_frame.build_stkvar_xrefs_ea(out, func_ea, start_offset,
        end_offset)


def add_func_regvar(func_ea: ida_idaapi.ea_t, ea1: ida_idaapi.ea_t, ea2:
    ida_idaapi.ea_t, canon: str, user: str, cmt: str) ->int:
    """Define a register variable. 
        
:param func_ea: any address of the function
:param ea1: range of addresses within the function where the definition will be used
:param ea2: range of addresses within the function where the definition will be used
:param canon: name of a general register
:param user: user-defined name for the register
:param cmt: comment for the definition
:returns: Register variable error codes"""
    return _ida_frame.add_func_regvar(func_ea, ea1, ea2, canon, user, cmt)


REGVAR_ERROR_OK = _ida_frame.REGVAR_ERROR_OK
"""all ok
"""
REGVAR_ERROR_ARG = _ida_frame.REGVAR_ERROR_ARG
"""function arguments are bad
"""
REGVAR_ERROR_RANGE = _ida_frame.REGVAR_ERROR_RANGE
"""the definition range is bad
"""
REGVAR_ERROR_NAME = _ida_frame.REGVAR_ERROR_NAME
"""the provided name(s) can't be accepted
"""


def find_func_regvar(*args) ->'ssize_t':
    """This function has the following signatures:

    0. find_func_regvar(rv: regvar_t *, func_ea: ida_idaapi.ea_t, ea1: ida_idaapi.ea_t, ea2: ida_idaapi.ea_t, canon: str, user: str) -> ssize_t
    1. find_func_regvar(rv: regvar_t *, func_ea: ida_idaapi.ea_t, ea: ida_idaapi.ea_t, canon: str) -> ssize_t

# 0: find_func_regvar(rv: regvar_t *, func_ea: ida_idaapi.ea_t, ea1: ida_idaapi.ea_t, ea2: ida_idaapi.ea_t, canon: str, user: str) -> ssize_t

Find a register variable definition (powerful version). One of 'canon' and 'user' should be nullptr. If both 'canon' and 'user' are nullptr it returns the first regvar definition in the range. 
        
:returns: index of the register variable, or -1 if not found

# 1: find_func_regvar(rv: regvar_t *, func_ea: ida_idaapi.ea_t, ea: ida_idaapi.ea_t, canon: str) -> ssize_t

Find a register variable definition. 
        
:returns: index of the register variable, or -1 if not found
"""
    return _ida_frame.find_func_regvar(*args)


def has_func_regvar(func_ea: ida_idaapi.ea_t, ea: ida_idaapi.ea_t) ->bool:
    """Is there a register variable definition? 
        
:param func_ea: any address of the function
:param ea: current address"""
    return _ida_frame.has_func_regvar(func_ea, ea)


def has_regvar(pfn: 'func_t *', ea: ida_idaapi.ea_t) ->bool:
    """Is there a register variable definition?

:param pfn: function in question
:param ea: current address"""
    return _ida_frame.has_regvar(pfn, ea)


def rename_func_regvar(func_ea: ida_idaapi.ea_t, index: 'ssize_t', user: str
    ) ->int:
    """Rename a register variable. 
        
:param func_ea: any address of the function
:param index: index of the register variable (see find_func_regvar())
:param user: new user-defined name for the register
:returns: Register variable error codes"""
    return _ida_frame.rename_func_regvar(func_ea, index, user)


def set_func_regvar_cmt(func_ea: ida_idaapi.ea_t, index: 'ssize_t', cmt: str
    ) ->int:
    """Set comment for a register variable. 
        
:param func_ea: any address of the function
:param index: index of the register variable (see find_func_regvar())
:param cmt: new comment
:returns: Register variable error codes"""
    return _ida_frame.set_func_regvar_cmt(func_ea, index, cmt)


def set_func_regvar_range(func_ea: ida_idaapi.ea_t, index: 'ssize_t', range:
    'range_t') ->int:
    """Update the address range of a register variable by index. Only the range is changed; to rename a regvar or change its comment use rename_func_regvar()/set_func_regvar_cmt(). The new range must be well-formed (start_ea < end_ea) and must keep the function's register variables sorted by start_ea. 
        
:param func_ea: any address of the function
:param index: index of the register variable (see find_func_regvar())
:param range: new address range for the register variable
:returns: Register variable error codes"""
    return _ida_frame.set_func_regvar_range(func_ea, index, range)


def del_func_regvar(func_ea: ida_idaapi.ea_t, ea1: ida_idaapi.ea_t, ea2:
    ida_idaapi.ea_t, canon: str) ->int:
    """Delete a register variable definition. 
        
:param func_ea: any address of the function
:param ea1: range of addresses within the function where the definition holds
:param ea2: range of addresses within the function where the definition holds
:param canon: name of a general register
:returns: Register variable error codes"""
    return _ida_frame.del_func_regvar(func_ea, ea1, ea2, canon)


def get_func_regvar_qty(func_ea: ida_idaapi.ea_t) ->int:
    """Get the number of register variables for a function. 
        
:param func_ea: function start address
:returns: number of register variables, or 0"""
    return _ida_frame.get_func_regvar_qty(func_ea)


def get_func_regvars(out: 'regvars_t', func_ea: ida_idaapi.ea_t) ->bool:
    """Get all register variables for a function. 
        
:param out: output vector of regvar_t
:param func_ea: function start address
:returns: success"""
    return _ida_frame.get_func_regvars(out, func_ea)


def get_func_regvar(out: 'regvar_t', func_ea: ida_idaapi.ea_t, index: 'ssize_t'
    ) ->bool:
    """Get a copy of a register variable by index. 
        
:param out: output regvar_t (deep copy)
:param func_ea: any address of the function
:param index: index of the register variable (see find_func_regvar())
:returns: false if the index is out of range"""
    return _ida_frame.get_func_regvar(out, func_ea, index)


def add_func_auto_stkpnt(func_ea: ida_idaapi.ea_t, ea: ida_idaapi.ea_t,
    delta: int) ->bool:
    """Add automatic SP register change point. 
        
:param func_ea: any address of the function, may be BADADDR to auto-resolve
:param ea: linear address where SP changes. usually this is the end of the instruction which modifies the stack pointer ( insn_t::ea+ insn_t::size)
:param delta: difference between old and new values of SP
:returns: success"""
    return _ida_frame.add_func_auto_stkpnt(func_ea, ea, delta)


def del_func_stkpnt(func_ea: ida_idaapi.ea_t, ea: ida_idaapi.ea_t) ->bool:
    """Delete SP register change point. 
        
:param func_ea: any address of the function, may be BADADDR to auto-resolve
:param ea: linear address
:returns: success"""
    return _ida_frame.del_func_stkpnt(func_ea, ea)


def get_func_spd(func_ea: ida_idaapi.ea_t, ea: ida_idaapi.ea_t) ->int:
    """Get difference between the initial and current values of ESP. 
        
:param func_ea: any address of the function, may be BADADDR to auto-resolve
:param ea: linear address of the instruction
:returns: 0 or the difference, usually a negative number. returns the sp-diff before executing the instruction."""
    return _ida_frame.get_func_spd(func_ea, ea)


def get_func_effective_spd(func_ea: ida_idaapi.ea_t, ea: ida_idaapi.ea_t
    ) ->int:
    """Get effective difference between the initial and current values of ESP. This function returns the sp-diff used by the instruction. The difference between get_func_spd() and get_func_effective_spd() is present only for instructions like "pop [esp+N]": they modify sp and use the modified value. 
        
:param func_ea: any address of the function, may be BADADDR to auto-resolve
:param ea: linear address
:returns: 0 or the difference, usually a negative number"""
    return _ida_frame.get_func_effective_spd(func_ea, ea)


def get_func_sp_delta(func_ea: ida_idaapi.ea_t, ea: ida_idaapi.ea_t) ->int:
    """Get modification of SP made at the specified location 
        
:param func_ea: any address of the function, may be BADADDR to auto-resolve
:param ea: linear address
:returns: 0 if the specified location doesn't contain a SP change point. otherwise return delta of SP modification."""
    return _ida_frame.get_func_sp_delta(func_ea, ea)


def set_func_auto_spd(func_ea: ida_idaapi.ea_t, ea: ida_idaapi.ea_t,
    new_spd: int) ->bool:
    """Set the cumulative SP delta at the given address. 
        
:param func_ea: any address of the function, may be BADADDR to auto-resolve
:param ea: linear address of the instruction
:param new_spd: new value of the cumulative SP delta
:returns: success"""
    return _ida_frame.set_func_auto_spd(func_ea, ea, new_spd)


def recalc_func_spd_for_basic_block(func_ea: ida_idaapi.ea_t, cur_ea:
    ida_idaapi.ea_t) ->bool:
    """Recalculate SP delta for the current instruction. The typical code snippet to calculate SP delta in a proc module is:

ea_t func_ea = get_func_start(insn.ea);
if ( may_trace_sp() && func_ea != BADADDR )
  if ( !recalc_func_spd_for_basic_block(func_ea, insn.ea) )
    trace_sp(func_ea, insn);


:param func_ea: any address of the function
:param cur_ea: linear address of the current instruction
:returns: true: the cumulative SP delta is set
:returns: false: the instruction at CUR_EA passes flow to the next instruction. SP delta must be set as a result of emulating the current instruction."""
    return _ida_frame.recalc_func_spd_for_basic_block(func_ea, cur_ea)


def get_func_stkpnt_qty(func_ea: ida_idaapi.ea_t) ->int:
    """Get the number of SP change points for a function. 
        
:param func_ea: function start address
:returns: number of SP change points, or 0 if no function / no points"""
    return _ida_frame.get_func_stkpnt_qty(func_ea)


def get_func_stkpnts(out: 'stkpnts_t', func_ea: ida_idaapi.ea_t) ->bool:
    """Get all SP change points for a function. 
        
:param out: output vector of stkpnt_t
:param func_ea: function start address
:returns: success"""
    return _ida_frame.get_func_stkpnts(out, func_ea)


def get_func_llabel_qty(func_ea: ida_idaapi.ea_t) ->int:
    """Get the number of local labels for a function. 
        
:param func_ea: function start address
:returns: number of local labels, or 0"""
    return _ida_frame.get_func_llabel_qty(func_ea)


def get_func_llabels(out: 'llabels_t', func_ea: ida_idaapi.ea_t) ->bool:
    """Get all local labels for a function. 
        
:param out: output vector of llabel_t
:param func_ea: function start address
:returns: success"""
    return _ida_frame.get_func_llabels(out, func_ea)


import ida_idaapi
add_frame = ida_idaapi._ida_deprecated(add_frame, 'add_frame_ea')
del_frame = ida_idaapi._ida_deprecated(del_frame, 'del_frame_ea')
set_frame_size = ida_idaapi._ida_deprecated(set_frame_size, 'set_frame_size_ea'
    )
get_frame_size = ida_idaapi._ida_deprecated(get_frame_size, 'get_frame_size_ea'
    )
get_frame_retsize = ida_idaapi._ida_deprecated(get_frame_retsize,
    'get_frame_retsize_ea')
get_frame_part = ida_idaapi._ida_deprecated(get_frame_part, 'get_frame_part_ea'
    )
get_func_frame = ida_idaapi._ida_deprecated(get_func_frame, 'get_func_frame_ea'
    )
soff_to_fpoff = ida_idaapi._ida_deprecated(soff_to_fpoff, 'soff_to_fpoff_ea')
update_fpd = ida_idaapi._ida_deprecated(update_fpd, 'update_fpd_ea')
define_stkvar = ida_idaapi._ida_deprecated(define_stkvar, 'define_stkvar_ea')
add_frame_member = ida_idaapi._ida_deprecated(add_frame_member,
    'add_frame_member_ea')
set_frame_member_type = ida_idaapi._ida_deprecated(set_frame_member_type,
    'set_frame_member_type_ea')
delete_frame_members = ida_idaapi._ida_deprecated(delete_frame_members,
    'delete_frame_members_ea')
build_stkvar_name = ida_idaapi._ida_deprecated(build_stkvar_name,
    'build_stkvar_name_ea')
calc_stkvar_struc_offset = ida_idaapi._ida_deprecated(calc_stkvar_struc_offset,
    'calc_stkvar_struc_offset_ea')
calc_frame_offset = ida_idaapi._ida_deprecated(calc_frame_offset,
    'calc_frame_offset_ea')
add_regvar = ida_idaapi._ida_deprecated(add_regvar, 'add_func_regvar')
find_regvar = ida_idaapi._ida_deprecated(find_regvar, 'find_func_regvar')
rename_regvar = ida_idaapi._ida_deprecated(rename_regvar, 'rename_func_regvar')
set_regvar_cmt = ida_idaapi._ida_deprecated(set_regvar_cmt,
    'set_func_regvar_cmt')
del_regvar = ida_idaapi._ida_deprecated(del_regvar, 'del_func_regvar')
has_regvar = ida_idaapi._ida_deprecated(has_regvar, 'has_func_regvar')
add_auto_stkpnt = ida_idaapi._ida_deprecated(add_auto_stkpnt,
    'add_func_auto_stkpnt')
del_stkpnt = ida_idaapi._ida_deprecated(del_stkpnt, 'del_func_stkpnt')
get_spd = ida_idaapi._ida_deprecated(get_spd, 'get_func_spd')
get_effective_spd = ida_idaapi._ida_deprecated(get_effective_spd,
    'get_func_effective_spd')
get_sp_delta = ida_idaapi._ida_deprecated(get_sp_delta, 'get_func_sp_delta')
set_auto_spd = ida_idaapi._ida_deprecated(set_auto_spd, 'set_func_auto_spd')
recalc_spd_for_basic_block = ida_idaapi._ida_deprecated(
    recalc_spd_for_basic_block, 'recalc_func_spd_for_basic_block')
build_stkvar_xrefs = ida_idaapi._ida_deprecated(build_stkvar_xrefs,
    'build_stkvar_xrefs_ea')
frame_off_args = ida_idaapi._ida_deprecated(frame_off_args, 'frame_off_args_ea'
    )
frame_off_retaddr = ida_idaapi._ida_deprecated(frame_off_retaddr,
    'frame_off_retaddr_ea')
frame_off_savregs = ida_idaapi._ida_deprecated(frame_off_savregs,
    'frame_off_savregs_ea')
frame_off_lvars = ida_idaapi._ida_deprecated(frame_off_lvars,
    'frame_off_lvars_ea')
is_funcarg_off = ida_idaapi._ida_deprecated(is_funcarg_off, 'is_funcarg_off_ea'
    )
lvar_off = ida_idaapi._ida_deprecated(lvar_off, 'lvar_off_ea')
