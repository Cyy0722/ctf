"""Apple Dyld Shared Cache (DSC) API.

A DSC:
is essentially, a large collection of `dylib` files (AKA _images_), packed together in an Apple-custom format those are used to limit the amount of overhead at program launch-time, by having a lot of the relocations/resolutions heavylifting already addressed in addition to _images_, the DSC-producing tooling creates specific regions whose purpose is to "link" the various images together. Those regions are known as "branch mappings" (older caches used "branch islands".) occasionally, you will also find some GOT's (and possibly "unknown regions") in the address space of a DSC DSC's can grow very large in size, and will then be split into multiple _files_ (e.g., iPhone 16 DSC's have north of 80 files)
All-in-all a DSC is an unusual beast, in the sense that hardly makes sense to load it all in an IDA database: you would end up with a a set of mostly-unrelated libraries.
Instead, an iterative approach is preferable: load whatever part of the DSC you need, when you need it.
This API provides exactly that.
# Key concepts/entities
images: the `dylib` files, packed in the DSC unknown regions: portions of the address space that ARE covered by the DSC's mappings, but are not referred to by any of the known entities. The address space is not missing - it's our understanding of the content that has a gap. branch islands/branch mappings: stubs, that help stitch together calls between images files: the file(s) that compose the DSC. When a DSC is composed of multiple files, the one that is used as the entrypoint, is called the "toplevel" file.
# Secondary concepts/entities
file mappings: (to not be confused with branch mappings!) internal, high-level representation of "portions" of a file. Typically files have somewhere between 1...5 mappings `region_info_t`: a "range": either a section of an image, or a branch mapping, GOT, unknown region... Typically, an image will have dozens of regions. See below for more info
# API
Keeping the above concepts in mind, navigating the API should be pretty straightforward: it's kept simple on-purpose.
A couple notes:
Use `get_dscu_svc()` to retrieve the API interface, Initially, the DSC loader will only load the DSC header, Additional images/regions can be loaded through the API, as needed. 
    """
from __future__ import annotations
from sys import version_info as _swig_python_version_info
if __package__ or '.' in __name__:
    from . import _ida_dscu
else:
    import _ida_dscu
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
SWIG_PYTHON_LEGACY_BOOL = _ida_dscu.SWIG_PYTHON_LEGACY_BOOL
from typing import Tuple, List, Union
import ida_idaapi


class symbol_match_vec_t(object):
    thisown = property(lambda x: x.this.own(), lambda x, v: x.this.own(v),
        doc='The membership flag')
    __repr__ = _swig_repr

    def __init__(self, *args):
        _ida_dscu.symbol_match_vec_t_swiginit(self, _ida_dscu.
            new_symbol_match_vec_t(*args))
    __swig_destroy__ = _ida_dscu.delete_symbol_match_vec_t

    def push_back(self, *args) ->'symbol_match_t &':
        return _ida_dscu.symbol_match_vec_t_push_back(self, *args)

    def pop_back(self) ->None:
        return _ida_dscu.symbol_match_vec_t_pop_back(self)

    def size(self) ->int:
        return _ida_dscu.symbol_match_vec_t_size(self)

    def empty(self) ->bool:
        return _ida_dscu.symbol_match_vec_t_empty(self)

    def at(self, _idx: int) ->'symbol_match_t const &':
        return _ida_dscu.symbol_match_vec_t_at(self, _idx)

    def qclear(self) ->None:
        return _ida_dscu.symbol_match_vec_t_qclear(self)

    def clear(self) ->None:
        return _ida_dscu.symbol_match_vec_t_clear(self)

    def resize(self, *args) ->None:
        return _ida_dscu.symbol_match_vec_t_resize(self, *args)

    def grow(self, *args) ->None:
        return _ida_dscu.symbol_match_vec_t_grow(self, *args)

    def capacity(self) ->int:
        return _ida_dscu.symbol_match_vec_t_capacity(self)

    def reserve(self, cnt: int) ->None:
        return _ida_dscu.symbol_match_vec_t_reserve(self, cnt)

    def truncate(self) ->None:
        return _ida_dscu.symbol_match_vec_t_truncate(self)

    def swap(self, r: 'symbol_match_vec_t') ->None:
        return _ida_dscu.symbol_match_vec_t_swap(self, r)

    def extract(self) ->'symbol_match_t *':
        return _ida_dscu.symbol_match_vec_t_extract(self)

    def inject(self, s: 'symbol_match_t', len: int) ->None:
        return _ida_dscu.symbol_match_vec_t_inject(self, s, len)

    def __eq__(self, r: 'symbol_match_vec_t') ->bool:
        return _ida_dscu.symbol_match_vec_t___eq__(self, r)

    def __ne__(self, r: 'symbol_match_vec_t') ->bool:
        return _ida_dscu.symbol_match_vec_t___ne__(self, r)

    def begin(self, *args) ->'qvector< symbol_match_t >::const_iterator':
        return _ida_dscu.symbol_match_vec_t_begin(self, *args)

    def end(self, *args) ->'qvector< symbol_match_t >::const_iterator':
        return _ida_dscu.symbol_match_vec_t_end(self, *args)

    def insert(self, it: 'symbol_match_t', x: 'symbol_match_t'
        ) ->'qvector< symbol_match_t >::iterator':
        return _ida_dscu.symbol_match_vec_t_insert(self, it, x)

    def erase(self, *args) ->'qvector< symbol_match_t >::iterator':
        return _ida_dscu.symbol_match_vec_t_erase(self, *args)

    def find(self, *args) ->'qvector< symbol_match_t >::const_iterator':
        return _ida_dscu.symbol_match_vec_t_find(self, *args)

    def has(self, x: 'symbol_match_t') ->bool:
        return _ida_dscu.symbol_match_vec_t_has(self, x)

    def add_unique(self, x: 'symbol_match_t') ->bool:
        return _ida_dscu.symbol_match_vec_t_add_unique(self, x)

    def _del(self, x: 'symbol_match_t') ->bool:
        return _ida_dscu.symbol_match_vec_t__del(self, x)

    def __len__(self) ->int:
        return _ida_dscu.symbol_match_vec_t___len__(self)

    def __getitem__(self, i: int) ->'symbol_match_t const &':
        return _ida_dscu.symbol_match_vec_t___getitem__(self, i)

    def __setitem__(self, i: int, v: 'symbol_match_t') ->None:
        return _ida_dscu.symbol_match_vec_t___setitem__(self, i, v)

    def append(self, x: 'symbol_match_t') ->None:
        return _ida_dscu.symbol_match_vec_t_append(self, x)

    def extend(self, x: 'symbol_match_vec_t') ->None:
        return _ida_dscu.symbol_match_vec_t_extend(self, x)
    front = ida_idaapi._qvector_front
    back = ida_idaapi._qvector_back
    __iter__ = ida_idaapi._bounded_getitem_iterator


_ida_dscu.symbol_match_vec_t_swigregister(symbol_match_vec_t)


class string_match_vec_t(object):
    thisown = property(lambda x: x.this.own(), lambda x, v: x.this.own(v),
        doc='The membership flag')
    __repr__ = _swig_repr

    def __init__(self, *args):
        _ida_dscu.string_match_vec_t_swiginit(self, _ida_dscu.
            new_string_match_vec_t(*args))
    __swig_destroy__ = _ida_dscu.delete_string_match_vec_t

    def push_back(self, *args) ->'string_match_t &':
        return _ida_dscu.string_match_vec_t_push_back(self, *args)

    def pop_back(self) ->None:
        return _ida_dscu.string_match_vec_t_pop_back(self)

    def size(self) ->int:
        return _ida_dscu.string_match_vec_t_size(self)

    def empty(self) ->bool:
        return _ida_dscu.string_match_vec_t_empty(self)

    def at(self, _idx: int) ->'string_match_t const &':
        return _ida_dscu.string_match_vec_t_at(self, _idx)

    def qclear(self) ->None:
        return _ida_dscu.string_match_vec_t_qclear(self)

    def clear(self) ->None:
        return _ida_dscu.string_match_vec_t_clear(self)

    def resize(self, *args) ->None:
        return _ida_dscu.string_match_vec_t_resize(self, *args)

    def grow(self, *args) ->None:
        return _ida_dscu.string_match_vec_t_grow(self, *args)

    def capacity(self) ->int:
        return _ida_dscu.string_match_vec_t_capacity(self)

    def reserve(self, cnt: int) ->None:
        return _ida_dscu.string_match_vec_t_reserve(self, cnt)

    def truncate(self) ->None:
        return _ida_dscu.string_match_vec_t_truncate(self)

    def swap(self, r: 'string_match_vec_t') ->None:
        return _ida_dscu.string_match_vec_t_swap(self, r)

    def extract(self) ->'string_match_t *':
        return _ida_dscu.string_match_vec_t_extract(self)

    def inject(self, s: 'string_match_t', len: int) ->None:
        return _ida_dscu.string_match_vec_t_inject(self, s, len)

    def __eq__(self, r: 'string_match_vec_t') ->bool:
        return _ida_dscu.string_match_vec_t___eq__(self, r)

    def __ne__(self, r: 'string_match_vec_t') ->bool:
        return _ida_dscu.string_match_vec_t___ne__(self, r)

    def begin(self, *args) ->'qvector< string_match_t >::const_iterator':
        return _ida_dscu.string_match_vec_t_begin(self, *args)

    def end(self, *args) ->'qvector< string_match_t >::const_iterator':
        return _ida_dscu.string_match_vec_t_end(self, *args)

    def insert(self, it: 'string_match_t', x: 'string_match_t'
        ) ->'qvector< string_match_t >::iterator':
        return _ida_dscu.string_match_vec_t_insert(self, it, x)

    def erase(self, *args) ->'qvector< string_match_t >::iterator':
        return _ida_dscu.string_match_vec_t_erase(self, *args)

    def find(self, *args) ->'qvector< string_match_t >::const_iterator':
        return _ida_dscu.string_match_vec_t_find(self, *args)

    def has(self, x: 'string_match_t') ->bool:
        return _ida_dscu.string_match_vec_t_has(self, x)

    def add_unique(self, x: 'string_match_t') ->bool:
        return _ida_dscu.string_match_vec_t_add_unique(self, x)

    def _del(self, x: 'string_match_t') ->bool:
        return _ida_dscu.string_match_vec_t__del(self, x)

    def __len__(self) ->int:
        return _ida_dscu.string_match_vec_t___len__(self)

    def __getitem__(self, i: int) ->'string_match_t const &':
        return _ida_dscu.string_match_vec_t___getitem__(self, i)

    def __setitem__(self, i: int, v: 'string_match_t') ->None:
        return _ida_dscu.string_match_vec_t___setitem__(self, i, v)

    def append(self, x: 'string_match_t') ->None:
        return _ida_dscu.string_match_vec_t_append(self, x)

    def extend(self, x: 'string_match_vec_t') ->None:
        return _ida_dscu.string_match_vec_t_extend(self, x)
    front = ida_idaapi._qvector_front
    back = ida_idaapi._qvector_back
    __iter__ = ida_idaapi._bounded_getitem_iterator


_ida_dscu.string_match_vec_t_swigregister(string_match_vec_t)


class region_info_vec_t(object):
    thisown = property(lambda x: x.this.own(), lambda x, v: x.this.own(v),
        doc='The membership flag')
    __repr__ = _swig_repr

    def __init__(self, *args):
        _ida_dscu.region_info_vec_t_swiginit(self, _ida_dscu.
            new_region_info_vec_t(*args))
    __swig_destroy__ = _ida_dscu.delete_region_info_vec_t

    def push_back(self, *args) ->'region_info_t &':
        return _ida_dscu.region_info_vec_t_push_back(self, *args)

    def pop_back(self) ->None:
        return _ida_dscu.region_info_vec_t_pop_back(self)

    def size(self) ->int:
        return _ida_dscu.region_info_vec_t_size(self)

    def empty(self) ->bool:
        return _ida_dscu.region_info_vec_t_empty(self)

    def at(self, _idx: int) ->'region_info_t const &':
        return _ida_dscu.region_info_vec_t_at(self, _idx)

    def qclear(self) ->None:
        return _ida_dscu.region_info_vec_t_qclear(self)

    def clear(self) ->None:
        return _ida_dscu.region_info_vec_t_clear(self)

    def resize(self, *args) ->None:
        return _ida_dscu.region_info_vec_t_resize(self, *args)

    def grow(self, *args) ->None:
        return _ida_dscu.region_info_vec_t_grow(self, *args)

    def capacity(self) ->int:
        return _ida_dscu.region_info_vec_t_capacity(self)

    def reserve(self, cnt: int) ->None:
        return _ida_dscu.region_info_vec_t_reserve(self, cnt)

    def truncate(self) ->None:
        return _ida_dscu.region_info_vec_t_truncate(self)

    def swap(self, r: 'region_info_vec_t') ->None:
        return _ida_dscu.region_info_vec_t_swap(self, r)

    def extract(self) ->'region_info_t *':
        return _ida_dscu.region_info_vec_t_extract(self)

    def inject(self, s: 'region_info_t', len: int) ->None:
        return _ida_dscu.region_info_vec_t_inject(self, s, len)

    def __eq__(self, r: 'region_info_vec_t') ->bool:
        return _ida_dscu.region_info_vec_t___eq__(self, r)

    def __ne__(self, r: 'region_info_vec_t') ->bool:
        return _ida_dscu.region_info_vec_t___ne__(self, r)

    def begin(self, *args) ->'qvector< region_info_t >::const_iterator':
        return _ida_dscu.region_info_vec_t_begin(self, *args)

    def end(self, *args) ->'qvector< region_info_t >::const_iterator':
        return _ida_dscu.region_info_vec_t_end(self, *args)

    def insert(self, it: 'region_info_t', x: 'region_info_t'
        ) ->'qvector< region_info_t >::iterator':
        return _ida_dscu.region_info_vec_t_insert(self, it, x)

    def erase(self, *args) ->'qvector< region_info_t >::iterator':
        return _ida_dscu.region_info_vec_t_erase(self, *args)

    def find(self, *args) ->'qvector< region_info_t >::const_iterator':
        return _ida_dscu.region_info_vec_t_find(self, *args)

    def has(self, x: 'region_info_t') ->bool:
        return _ida_dscu.region_info_vec_t_has(self, x)

    def add_unique(self, x: 'region_info_t') ->bool:
        return _ida_dscu.region_info_vec_t_add_unique(self, x)

    def _del(self, x: 'region_info_t') ->bool:
        return _ida_dscu.region_info_vec_t__del(self, x)

    def __len__(self) ->int:
        return _ida_dscu.region_info_vec_t___len__(self)

    def __getitem__(self, i: int) ->'region_info_t const &':
        return _ida_dscu.region_info_vec_t___getitem__(self, i)

    def __setitem__(self, i: int, v: 'region_info_t') ->None:
        return _ida_dscu.region_info_vec_t___setitem__(self, i, v)

    def append(self, x: 'region_info_t') ->None:
        return _ida_dscu.region_info_vec_t_append(self, x)

    def extend(self, x: 'region_info_vec_t') ->None:
        return _ida_dscu.region_info_vec_t_extend(self, x)
    front = ida_idaapi._qvector_front
    back = ida_idaapi._qvector_back
    __iter__ = ida_idaapi._bounded_getitem_iterator


_ida_dscu.region_info_vec_t_swigregister(region_info_vec_t)


class mapping_coords_vec_t(object):
    thisown = property(lambda x: x.this.own(), lambda x, v: x.this.own(v),
        doc='The membership flag')
    __repr__ = _swig_repr

    def __init__(self, *args):
        _ida_dscu.mapping_coords_vec_t_swiginit(self, _ida_dscu.
            new_mapping_coords_vec_t(*args))
    __swig_destroy__ = _ida_dscu.delete_mapping_coords_vec_t

    def push_back(self, *args) ->'mapping_coords_t &':
        return _ida_dscu.mapping_coords_vec_t_push_back(self, *args)

    def pop_back(self) ->None:
        return _ida_dscu.mapping_coords_vec_t_pop_back(self)

    def size(self) ->int:
        return _ida_dscu.mapping_coords_vec_t_size(self)

    def empty(self) ->bool:
        return _ida_dscu.mapping_coords_vec_t_empty(self)

    def at(self, _idx: int) ->'mapping_coords_t const &':
        return _ida_dscu.mapping_coords_vec_t_at(self, _idx)

    def qclear(self) ->None:
        return _ida_dscu.mapping_coords_vec_t_qclear(self)

    def clear(self) ->None:
        return _ida_dscu.mapping_coords_vec_t_clear(self)

    def resize(self, *args) ->None:
        return _ida_dscu.mapping_coords_vec_t_resize(self, *args)

    def grow(self, *args) ->None:
        return _ida_dscu.mapping_coords_vec_t_grow(self, *args)

    def capacity(self) ->int:
        return _ida_dscu.mapping_coords_vec_t_capacity(self)

    def reserve(self, cnt: int) ->None:
        return _ida_dscu.mapping_coords_vec_t_reserve(self, cnt)

    def truncate(self) ->None:
        return _ida_dscu.mapping_coords_vec_t_truncate(self)

    def swap(self, r: 'mapping_coords_vec_t') ->None:
        return _ida_dscu.mapping_coords_vec_t_swap(self, r)

    def extract(self) ->'mapping_coords_t *':
        return _ida_dscu.mapping_coords_vec_t_extract(self)

    def inject(self, s: 'mapping_coords_t', len: int) ->None:
        return _ida_dscu.mapping_coords_vec_t_inject(self, s, len)

    def __eq__(self, r: 'mapping_coords_vec_t') ->bool:
        return _ida_dscu.mapping_coords_vec_t___eq__(self, r)

    def __ne__(self, r: 'mapping_coords_vec_t') ->bool:
        return _ida_dscu.mapping_coords_vec_t___ne__(self, r)

    def begin(self, *args) ->'qvector< mapping_coords_t >::const_iterator':
        return _ida_dscu.mapping_coords_vec_t_begin(self, *args)

    def end(self, *args) ->'qvector< mapping_coords_t >::const_iterator':
        return _ida_dscu.mapping_coords_vec_t_end(self, *args)

    def insert(self, it: 'mapping_coords_t', x: 'mapping_coords_t'
        ) ->'qvector< mapping_coords_t >::iterator':
        return _ida_dscu.mapping_coords_vec_t_insert(self, it, x)

    def erase(self, *args) ->'qvector< mapping_coords_t >::iterator':
        return _ida_dscu.mapping_coords_vec_t_erase(self, *args)

    def find(self, *args) ->'qvector< mapping_coords_t >::const_iterator':
        return _ida_dscu.mapping_coords_vec_t_find(self, *args)

    def has(self, x: 'mapping_coords_t') ->bool:
        return _ida_dscu.mapping_coords_vec_t_has(self, x)

    def add_unique(self, x: 'mapping_coords_t') ->bool:
        return _ida_dscu.mapping_coords_vec_t_add_unique(self, x)

    def _del(self, x: 'mapping_coords_t') ->bool:
        return _ida_dscu.mapping_coords_vec_t__del(self, x)

    def __len__(self) ->int:
        return _ida_dscu.mapping_coords_vec_t___len__(self)

    def __getitem__(self, i: int) ->'mapping_coords_t const &':
        return _ida_dscu.mapping_coords_vec_t___getitem__(self, i)

    def __setitem__(self, i: int, v: 'mapping_coords_t') ->None:
        return _ida_dscu.mapping_coords_vec_t___setitem__(self, i, v)

    def append(self, x: 'mapping_coords_t') ->None:
        return _ida_dscu.mapping_coords_vec_t_append(self, x)

    def extend(self, x: 'mapping_coords_vec_t') ->None:
        return _ida_dscu.mapping_coords_vec_t_extend(self, x)
    front = ida_idaapi._qvector_front
    back = ida_idaapi._qvector_back
    __iter__ = ida_idaapi._bounded_getitem_iterator


_ida_dscu.mapping_coords_vec_t_swigregister(mapping_coords_vec_t)


class dependency_match_entry_vec_t(object):
    thisown = property(lambda x: x.this.own(), lambda x, v: x.this.own(v),
        doc='The membership flag')
    __repr__ = _swig_repr

    def __init__(self, *args):
        _ida_dscu.dependency_match_entry_vec_t_swiginit(self, _ida_dscu.
            new_dependency_match_entry_vec_t(*args))
    __swig_destroy__ = _ida_dscu.delete_dependency_match_entry_vec_t

    def push_back(self, *args) ->'dependency_match_entry_t &':
        return _ida_dscu.dependency_match_entry_vec_t_push_back(self, *args)

    def pop_back(self) ->None:
        return _ida_dscu.dependency_match_entry_vec_t_pop_back(self)

    def size(self) ->int:
        return _ida_dscu.dependency_match_entry_vec_t_size(self)

    def empty(self) ->bool:
        return _ida_dscu.dependency_match_entry_vec_t_empty(self)

    def at(self, _idx: int) ->'dependency_match_entry_t const &':
        return _ida_dscu.dependency_match_entry_vec_t_at(self, _idx)

    def qclear(self) ->None:
        return _ida_dscu.dependency_match_entry_vec_t_qclear(self)

    def clear(self) ->None:
        return _ida_dscu.dependency_match_entry_vec_t_clear(self)

    def resize(self, *args) ->None:
        return _ida_dscu.dependency_match_entry_vec_t_resize(self, *args)

    def grow(self, *args) ->None:
        return _ida_dscu.dependency_match_entry_vec_t_grow(self, *args)

    def capacity(self) ->int:
        return _ida_dscu.dependency_match_entry_vec_t_capacity(self)

    def reserve(self, cnt: int) ->None:
        return _ida_dscu.dependency_match_entry_vec_t_reserve(self, cnt)

    def truncate(self) ->None:
        return _ida_dscu.dependency_match_entry_vec_t_truncate(self)

    def swap(self, r: 'dependency_match_entry_vec_t') ->None:
        return _ida_dscu.dependency_match_entry_vec_t_swap(self, r)

    def extract(self) ->'dependency_match_entry_t *':
        return _ida_dscu.dependency_match_entry_vec_t_extract(self)

    def inject(self, s: 'dependency_match_entry_t', len: int) ->None:
        return _ida_dscu.dependency_match_entry_vec_t_inject(self, s, len)

    def __eq__(self, r: 'dependency_match_entry_vec_t') ->bool:
        return _ida_dscu.dependency_match_entry_vec_t___eq__(self, r)

    def __ne__(self, r: 'dependency_match_entry_vec_t') ->bool:
        return _ida_dscu.dependency_match_entry_vec_t___ne__(self, r)

    def begin(self, *args
        ) ->'qvector< dependency_match_entry_t >::const_iterator':
        return _ida_dscu.dependency_match_entry_vec_t_begin(self, *args)

    def end(self, *args
        ) ->'qvector< dependency_match_entry_t >::const_iterator':
        return _ida_dscu.dependency_match_entry_vec_t_end(self, *args)

    def insert(self, it: 'dependency_match_entry_t', x:
        'dependency_match_entry_t'
        ) ->'qvector< dependency_match_entry_t >::iterator':
        return _ida_dscu.dependency_match_entry_vec_t_insert(self, it, x)

    def erase(self, *args) ->'qvector< dependency_match_entry_t >::iterator':
        return _ida_dscu.dependency_match_entry_vec_t_erase(self, *args)

    def find(self, *args
        ) ->'qvector< dependency_match_entry_t >::const_iterator':
        return _ida_dscu.dependency_match_entry_vec_t_find(self, *args)

    def has(self, x: 'dependency_match_entry_t') ->bool:
        return _ida_dscu.dependency_match_entry_vec_t_has(self, x)

    def add_unique(self, x: 'dependency_match_entry_t') ->bool:
        return _ida_dscu.dependency_match_entry_vec_t_add_unique(self, x)

    def _del(self, x: 'dependency_match_entry_t') ->bool:
        return _ida_dscu.dependency_match_entry_vec_t__del(self, x)

    def __len__(self) ->int:
        return _ida_dscu.dependency_match_entry_vec_t___len__(self)

    def __getitem__(self, i: int) ->'dependency_match_entry_t const &':
        return _ida_dscu.dependency_match_entry_vec_t___getitem__(self, i)

    def __setitem__(self, i: int, v: 'dependency_match_entry_t') ->None:
        return _ida_dscu.dependency_match_entry_vec_t___setitem__(self, i, v)

    def append(self, x: 'dependency_match_entry_t') ->None:
        return _ida_dscu.dependency_match_entry_vec_t_append(self, x)

    def extend(self, x: 'dependency_match_entry_vec_t') ->None:
        return _ida_dscu.dependency_match_entry_vec_t_extend(self, x)
    front = ida_idaapi._qvector_front
    back = ida_idaapi._qvector_back
    __iter__ = ida_idaapi._bounded_getitem_iterator


_ida_dscu.dependency_match_entry_vec_t_swigregister(
    dependency_match_entry_vec_t)


def get_dscu_svc() ->'dscu_svc_t *':
    """Retrieve the "shared cache services".
The returned instance is shared, and must not be deleted. Furthermore, the following situations will cause this function to return a `nullptr`:
* we are currently not operating on a shared cache * `dscu_bootstrap` wasn't called (by the loader) * an error occurs

:returns: the services instance, or nullptr"""
    return _ida_dscu.get_dscu_svc()


rt_invalid = _ida_dscu.rt_invalid
"""Invalid.
"""
rt_image_entity = _ida_dscu.rt_image_entity
"""A subset of an image (segment, section, ...).
"""
rt_island = _ida_dscu.rt_island
"""A branch island.
"""
rt_header = _ida_dscu.rt_header
"""The dyld header.
"""
rt_mapping = _ida_dscu.rt_mapping
"""A subcache branch mapping.
"""
rt_unknown = _ida_dscu.rt_unknown
"""A covered cache region whose content we don't (yet) identify.
"""
rt_got = _ida_dscu.rt_got
"""A Global Offset Table.
"""
rt_cache_data = _ida_dscu.rt_cache_data
"""Cache-wide named data (e.g. a linkedit subcache mapping).
"""


class mapping_coords_t(object):
    thisown = property(lambda x: x.this.own(), lambda x, v: x.this.own(v),
        doc='The membership flag')
    __repr__ = _swig_repr
    file_index: 'int16' = property(_ida_dscu.
        mapping_coords_t_file_index_get, _ida_dscu.
        mapping_coords_t_file_index_set)
    mapping_index: 'int16' = property(_ida_dscu.
        mapping_coords_t_mapping_index_get, _ida_dscu.
        mapping_coords_t_mapping_index_set)
    """the toplevel/subcache to which `mapping_index` applies. `0` means toplevel file
"""

    def __eq__(self, r: 'mapping_coords_t') ->bool:
        return _ida_dscu.mapping_coords_t___eq__(self, r)

    def __ne__(self, r: 'mapping_coords_t') ->bool:
        return _ida_dscu.mapping_coords_t___ne__(self, r)

    def valid(self) ->bool:
        return _ida_dscu.mapping_coords_t_valid(self)

    @staticmethod
    def make_invalid() ->'mapping_coords_t':
        return _ida_dscu.mapping_coords_t_make_invalid()

    def __str__(self) ->str:
        return _ida_dscu.mapping_coords_t___str__(self)
    __repr__ = __str__

    def __init__(self):
        _ida_dscu.mapping_coords_t_swiginit(self, _ida_dscu.
            new_mapping_coords_t())
    __swig_destroy__ = _ida_dscu.delete_mapping_coords_t


_ida_dscu.mapping_coords_t_swigregister(mapping_coords_t)


class region_info_t(object):
    thisown = property(lambda x: x.this.own(), lambda x, v: x.this.own(v),
        doc='The membership flag')
    __repr__ = _swig_repr
    start: ida_idaapi.ea_t = property(_ida_dscu.region_info_t_start_get,
        _ida_dscu.region_info_t_start_set)
    size: 'asize_t' = property(_ida_dscu.region_info_t_size_get, _ida_dscu.
        region_info_t_size_set)
    """Coordinates in address space.
"""
    type: 'region_type_t' = property(_ida_dscu.region_info_t_type_get,
        _ida_dscu.region_info_t_type_set)
    """Size in bytes.
"""
    image_index: int = property(_ida_dscu.region_info_t_image_index_get,
        _ida_dscu.region_info_t_image_index_set)
    branch_island_number: int = property(_ida_dscu.
        region_info_t_branch_island_number_get, _ida_dscu.
        region_info_t_branch_island_number_set)
    """for `rt_image`
"""
    name: 'char [40]' = property(_ida_dscu.region_info_t_name_get,
        _ida_dscu.region_info_t_name_set)

    def swap(self, r: 'region_info_t') ->None:
        """region name (e.g., `__text`). Not unique
"""
        return _ida_dscu.region_info_t_swap(self, r)

    def get_range(self) ->'range_t':
        return _ida_dscu.region_info_t_get_range(self)

    def __eq__(self, r: 'region_info_t') ->bool:
        return _ida_dscu.region_info_t___eq__(self, r)

    def __ne__(self, r: 'region_info_t') ->bool:
        return _ida_dscu.region_info_t___ne__(self, r)

    def __str__(self) ->str:
        return _ida_dscu.region_info_t___str__(self)
    __repr__ = __str__

    def __init__(self):
        _ida_dscu.region_info_t_swiginit(self, _ida_dscu.new_region_info_t())
    __swig_destroy__ = _ida_dscu.delete_region_info_t


_ida_dscu.region_info_t_swigregister(region_info_t)


class address_info_t(object):
    thisown = property(lambda x: x.this.own(), lambda x, v: x.this.own(v),
        doc='The membership flag')
    __repr__ = _swig_repr
    region: 'region_info_t' = property(_ida_dscu.address_info_t_region_get,
        _ida_dscu.address_info_t_region_set)
    """Region containing the address (type=rt_invalid if not found).
"""
    mapping: 'mapping_coords_t' = property(_ida_dscu.
        address_info_t_mapping_get, _ida_dscu.address_info_t_mapping_set)
    """Mapping that backs the address.
"""
    file_offset: 'uint64' = property(_ida_dscu.
        address_info_t_file_offset_get, _ida_dscu.
        address_info_t_file_offset_set)
    """Offset within the on-disk file backing mapping.
"""

    def valid(self) ->bool:
        return _ida_dscu.address_info_t_valid(self)

    def __str__(self) ->str:
        return _ida_dscu.address_info_t___str__(self)
    __repr__ = __str__

    def __init__(self):
        _ida_dscu.address_info_t_swiginit(self, _ida_dscu.new_address_info_t())
    __swig_destroy__ = _ida_dscu.delete_address_info_t


_ida_dscu.address_info_t_swigregister(address_info_t)


class dscu_load_request_t(object):
    thisown = property(lambda x: x.this.own(), lambda x, v: x.this.own(v),
        doc='The membership flag')
    __repr__ = _swig_repr
    images: 'intvec_t' = property(_ida_dscu.dscu_load_request_t_images_get,
        _ida_dscu.dscu_load_request_t_images_set)
    """image indexes
"""
    islands: 'intvec_t' = property(_ida_dscu.
        dscu_load_request_t_islands_get, _ida_dscu.
        dscu_load_request_t_islands_set)
    """branch island numbers
"""
    mappings: 'eavec_t' = property(_ida_dscu.
        dscu_load_request_t_mappings_get, _ida_dscu.
        dscu_load_request_t_mappings_set)
    """branch mappings
"""
    gots: 'eavec_t' = property(_ida_dscu.dscu_load_request_t_gots_get,
        _ida_dscu.dscu_load_request_t_gots_set)
    """global offset table ranges
"""
    unknown_regions: 'eavec_t' = property(_ida_dscu.
        dscu_load_request_t_unknown_regions_get, _ida_dscu.
        dscu_load_request_t_unknown_regions_set)
    """unknown-region ranges (covered, but unidentified)
"""
    cache_data: 'eavec_t' = property(_ida_dscu.
        dscu_load_request_t_cache_data_get, _ida_dscu.
        dscu_load_request_t_cache_data_set)
    """cache-wide data ranges (e.g. linkedit subcache mappings)
"""
    flags: int = property(_ida_dscu.dscu_load_request_t_flags_get,
        _ida_dscu.dscu_load_request_t_flags_set)

    def __init__(self, *args):
        _ida_dscu.dscu_load_request_t_swiginit(self, _ida_dscu.
            new_dscu_load_request_t(*args))

    def add_region(self, ri: 'region_info_t') ->None:
        return _ida_dscu.dscu_load_request_t_add_region(self, ri)

    def add_regions(self, ris: 'region_info_vec_t') ->None:
        return _ida_dscu.dscu_load_request_t_add_regions(self, ris)

    def clear(self) ->None:
        return _ida_dscu.dscu_load_request_t_clear(self)

    def empty(self) ->bool:
        return _ida_dscu.dscu_load_request_t_empty(self)
    __swig_destroy__ = _ida_dscu.delete_dscu_load_request_t


_ida_dscu.dscu_load_request_t_swigregister(dscu_load_request_t)
DLRF_UNDO_ON_FAILURE = _ida_dscu.DLRF_UNDO_ON_FAILURE
"""failure to satisfy any part of the request, will revert everything
"""
DLRF_CREATE_UNDO_POINT = _ida_dscu.DLRF_CREATE_UNDO_POINT
"""should the request create a new undo point (or rely on the last created one and undo to that.)
"""
DLRF_SILENT = _ida_dscu.DLRF_SILENT
"""don't emit `loader_finished` notification
"""
DLRF_ASK_CONFIRMATION = _ida_dscu.DLRF_ASK_CONFIRMATION
"""ask the user's confirmation before performing the load
"""
DLRF_DEFAULT = _ida_dscu.DLRF_DEFAULT
"""default set of flags for DSC load requests
"""


class symbol_match_t(object):
    thisown = property(lambda x: x.this.own(), lambda x, v: x.this.own(v),
        doc='The membership flag')
    __repr__ = _swig_repr
    symbol: 'std::string_view' = property(_ida_dscu.
        symbol_match_t_symbol_get, _ida_dscu.symbol_match_t_symbol_set)
    """Matching symbol name; the view is valid for the lifetime of the dscu_svc_t.
"""
    ea: ida_idaapi.ea_t = property(_ida_dscu.symbol_match_t_ea_get,
        _ida_dscu.symbol_match_t_ea_set)
    """Address of the symbol.
"""
    image_index: int = property(_ida_dscu.symbol_match_t_image_index_get,
        _ida_dscu.symbol_match_t_image_index_set)
    """Owning image index, or -1 if the symbol came from the cache's local symbol table (.symbols).
"""

    def __eq__(self, r: 'symbol_match_t') ->bool:
        return _ida_dscu.symbol_match_t___eq__(self, r)

    def __ne__(self, r: 'symbol_match_t') ->bool:
        return _ida_dscu.symbol_match_t___ne__(self, r)

    def __str__(self) ->str:
        return _ida_dscu.symbol_match_t___str__(self)
    __repr__ = __str__

    def __init__(self):
        _ida_dscu.symbol_match_t_swiginit(self, _ida_dscu.new_symbol_match_t())
    __swig_destroy__ = _ida_dscu.delete_symbol_match_t


_ida_dscu.symbol_match_t_swigregister(symbol_match_t)


class string_match_t(object):
    thisown = property(lambda x: x.this.own(), lambda x, v: x.this.own(v),
        doc='The membership flag')
    __repr__ = _swig_repr
    ea: ida_idaapi.ea_t = property(_ida_dscu.string_match_t_ea_get,
        _ida_dscu.string_match_t_ea_set)
    """Mapped address; BADADDR for non-image hits.
"""
    image_index: int = property(_ida_dscu.string_match_t_image_index_get,
        _ida_dscu.string_match_t_image_index_set)
    """Owning image index, or -1 if the hit came from a non-image blob (.symbols, branch mappings, other adjacent files). 
        """
    file_index: int = property(_ida_dscu.string_match_t_file_index_get,
        _ida_dscu.string_match_t_file_index_set)
    """When image_index == -1: the file the hit lives in (see get_file_name()). 
        """
    file_offset: 'uint64' = property(_ida_dscu.
        string_match_t_file_offset_get, _ida_dscu.
        string_match_t_file_offset_set)
    """Offset within that file (when image_index == -1).
"""
    context: str = property(_ida_dscu.string_match_t_context_get, _ida_dscu
        .string_match_t_context_set)
    """Bytes around the match, for display.
"""

    def __eq__(self, r: 'string_match_t') ->bool:
        return _ida_dscu.string_match_t___eq__(self, r)

    def __ne__(self, r: 'string_match_t') ->bool:
        return _ida_dscu.string_match_t___ne__(self, r)

    def __str__(self) ->str:
        return _ida_dscu.string_match_t___str__(self)
    __repr__ = __str__

    def __init__(self):
        _ida_dscu.string_match_t_swiginit(self, _ida_dscu.new_string_match_t())
    __swig_destroy__ = _ida_dscu.delete_string_match_t


_ida_dscu.string_match_t_swigregister(string_match_t)


class dependency_match_entry_t(object):
    thisown = property(lambda x: x.this.own(), lambda x, v: x.this.own(v),
        doc='The membership flag')
    __repr__ = _swig_repr
    image_name: str = property(_ida_dscu.
        dependency_match_entry_t_image_name_get, _ida_dscu.
        dependency_match_entry_t_image_name_set)
    """The image name.
"""
    image_index: int = property(_ida_dscu.
        dependency_match_entry_t_image_index_get, _ida_dscu.
        dependency_match_entry_t_image_index_set)
    """The image index in this DSC (-1 if not found).
"""
    load_command_type: int = property(_ida_dscu.
        dependency_match_entry_t_load_command_type_get, _ida_dscu.
        dependency_match_entry_t_load_command_type_set)
    """Load command type. One of ACH_LC_*.
"""

    def __eq__(self, r: 'dependency_match_entry_t') ->bool:
        return _ida_dscu.dependency_match_entry_t___eq__(self, r)

    def __ne__(self, r: 'dependency_match_entry_t') ->bool:
        return _ida_dscu.dependency_match_entry_t___ne__(self, r)

    def __str__(self) ->str:
        return _ida_dscu.dependency_match_entry_t___str__(self)
    __repr__ = __str__

    def __init__(self):
        _ida_dscu.dependency_match_entry_t_swiginit(self, _ida_dscu.
            new_dependency_match_entry_t())
    __swig_destroy__ = _ida_dscu.delete_dependency_match_entry_t


_ida_dscu.dependency_match_entry_t_swigregister(dependency_match_entry_t)


class dependency_match_result_t(dependency_match_entry_vec_t):
    thisown = property(lambda x: x.this.own(), lambda x, v: x.this.own(v),
        doc='The membership flag')
    __repr__ = _swig_repr

    def __init__(self):
        _ida_dscu.dependency_match_result_t_swiginit(self, _ida_dscu.
            new_dependency_match_result_t())
    __swig_destroy__ = _ida_dscu.delete_dependency_match_result_t


_ida_dscu.dependency_match_result_t_swigregister(dependency_match_result_t)


class dscu_svc_t(object):
    thisown = property(lambda x: x.this.own(), lambda x, v: x.this.own(v),
        doc='The membership flag')

    def __init__(self, *args, **kwargs):
        raise AttributeError('No constructor defined - class is abstract')
    __repr__ = _swig_repr
    __swig_destroy__ = _ida_dscu.delete_dscu_svc_t

    def get_input_file_path(self) ->Union[str, None]:
        """Retrieve the path to the dyld_shared_cache file on disk. 
        
:returns: true on success"""
        return _ida_dscu.dscu_svc_t_get_input_file_path(self)

    def get_dyld_slide(self) ->'adiff_t':
        """Return the cumulative ASLR slide applied to the cache.
"""
        return _ida_dscu.dscu_svc_t_get_dyld_slide(self)

    def update_dyld_slide(self, delta: 'adiff_t') ->None:
        """Apply an additional slide delta and reload the cache. 
        
:param delta: slide increment (added to the current slide)"""
        return _ida_dscu.dscu_svc_t_update_dyld_slide(self, delta)

    def get_files_names(self) ->None:
        return _ida_dscu.dscu_svc_t_get_files_names(self)

    def get_file_name(self, file_index: int) ->Union[str, None]:
        return _ida_dscu.dscu_svc_t_get_file_name(self, file_index)

    def get_file_index(self, file_name: str) ->int:
        return _ida_dscu.dscu_svc_t_get_file_index(self, file_name)

    def get_file_mappings(self, file_name: str) ->bool:
        return _ida_dscu.dscu_svc_t_get_file_mappings(self, file_name)

    def get_mapping_range(self, mapping: 'mapping_coords_t') ->bool:
        return _ida_dscu.dscu_svc_t_get_mapping_range(self, mapping)

    def locate_address(self, ea: ida_idaapi.ea_t) ->'address_info_t':
        return _ida_dscu.dscu_svc_t_locate_address(self, ea)

    def get_region(self, ri: 'region_info_t', region_index: int, full: bool
        =True) ->bool:
        return _ida_dscu.dscu_svc_t_get_region(self, ri, region_index, full)

    def get_region_by_ea(self, ri: 'region_info_t', ea: ida_idaapi.ea_t,
        out_region_index: 'size_t *'=None, full: bool=True) ->bool:
        return _ida_dscu.dscu_svc_t_get_region_by_ea(self, ri, ea,
            out_region_index, full)

    def get_regions(self, region_indexes: 'sizevec_t const *'=None, full:
        bool=True) ->None:
        return _ida_dscu.dscu_svc_t_get_regions(self, region_indexes, full)

    def get_images_count(self) ->int:
        return _ida_dscu.dscu_svc_t_get_images_count(self)

    def get_images_names(self) ->None:
        return _ida_dscu.dscu_svc_t_get_images_names(self)

    def get_image_index(self, image_name: str) ->int:
        return _ida_dscu.dscu_svc_t_get_image_index(self, image_name)

    def get_image_name(self, image_index: int) ->Union[str, None]:
        return _ida_dscu.dscu_svc_t_get_image_name(self, image_index)

    def get_image_filename(self, image_index: int) ->Union[str, None]:
        return _ida_dscu.dscu_svc_t_get_image_filename(self, image_index)

    def get_image_mapping(self, *args) ->'mapping_coords_t':
        return _ida_dscu.dscu_svc_t_get_image_mapping(self, *args)

    def is_image_loaded(self, *args) ->bool:
        return _ida_dscu.dscu_svc_t_is_image_loaded(self, *args)

    def get_image_file_name(self, *args) ->bool:
        return _ida_dscu.dscu_svc_t_get_image_file_name(self, *args)

    def get_image_regions(self, *args) ->bool:
        return _ida_dscu.dscu_svc_t_get_image_regions(self, *args)

    def get_image_regions_indexes(self, *args) ->bool:
        return _ida_dscu.dscu_svc_t_get_image_regions_indexes(self, *args)

    def get_image_dependencies(self, *args) ->bool:
        return _ida_dscu.dscu_svc_t_get_image_dependencies(self, *args)

    def get_image_address(self, image_index: int) ->ida_idaapi.ea_t:
        return _ida_dscu.dscu_svc_t_get_image_address(self, image_index)

    def get_image_total_size(self, *args) ->'uint64':
        return _ida_dscu.dscu_svc_t_get_image_total_size(self, *args)

    def get_image_file_index(self, *args) ->int:
        return _ida_dscu.dscu_svc_t_get_image_file_index(self, *args)

    def get_images_dependencies(self, images_indexes: 'intvec_t const &',
        depth: int=1) ->bool:
        return _ida_dscu.dscu_svc_t_get_images_dependencies(self,
            images_indexes, depth)

    def is_island_loaded(self, island_index: int) ->bool:
        return _ida_dscu.dscu_svc_t_is_island_loaded(self, island_index)

    def load_image(self, *args) ->bool:
        return _ida_dscu.dscu_svc_t_load_image(self, *args)

    def load_island(self, *args) ->bool:
        return _ida_dscu.dscu_svc_t_load_island(self, *args)

    def load_branch_mapping(self, *args) ->bool:
        return _ida_dscu.dscu_svc_t_load_branch_mapping(self, *args)

    def is_mapping_loaded(self, mapping_addr: ida_idaapi.ea_t) ->bool:
        return _ida_dscu.dscu_svc_t_is_mapping_loaded(self, mapping_addr)

    def load_got(self, *args) ->bool:
        return _ida_dscu.dscu_svc_t_load_got(self, *args)

    def is_got_loaded(self, got_addr: ida_idaapi.ea_t) ->bool:
        return _ida_dscu.dscu_svc_t_is_got_loaded(self, got_addr)

    def load_unknown_region(self, *args) ->bool:
        return _ida_dscu.dscu_svc_t_load_unknown_region(self, *args)

    def is_unknown_region_loaded(self, ea: ida_idaapi.ea_t) ->bool:
        return _ida_dscu.dscu_svc_t_is_unknown_region_loaded(self, ea)

    def load_cache_data(self, *args) ->bool:
        return _ida_dscu.dscu_svc_t_load_cache_data(self, *args)

    def is_cache_data_loaded(self, cache_data_addr: ida_idaapi.ea_t) ->bool:
        return _ida_dscu.dscu_svc_t_is_cache_data_loaded(self, cache_data_addr)

    def load_regions(self, regions: 'dscu_load_request_t') ->bool:
        return _ida_dscu.dscu_svc_t_load_regions(self, regions)

    def get_load_regions_requests_count(self) ->int:
        return _ida_dscu.dscu_svc_t_get_load_regions_requests_count(self)

    def get_region_type(self, region_index: int) ->'region_type_t':
        return _ida_dscu.dscu_svc_t_get_region_type(self, region_index)

    def query_symbols(self, range: 'range_t') ->bool:
        return _ida_dscu.dscu_svc_t_query_symbols(self, range)

    def query_symbol(self, ea: ida_idaapi.ea_t) ->'std::string_view':
        return _ida_dscu.dscu_svc_t_query_symbol(self, ea)

    def query_exported_symbol(self, ea: ida_idaapi.ea_t) ->'std::string_view':
        return _ida_dscu.dscu_svc_t_query_exported_symbol(self, ea)

    def find_symbol(self, *args) ->bool:
        return _ida_dscu.dscu_svc_t_find_symbol(self, *args)

    def find_string(self, *args) ->bool:
        return _ida_dscu.dscu_svc_t_find_string(self, *args)

    def has_local_symbols(self) ->bool:
        return _ida_dscu.dscu_svc_t_has_local_symbols(self)
    dmc_ok = _ida_dscu.dscu_svc_t_dmc_ok
    dmc_bad_file = _ida_dscu.dscu_svc_t_dmc_bad_file
    dmc_cpu_mismatch = _ida_dscu.dscu_svc_t_dmc_cpu_mismatch
    dmc_platform_mismatch = _ida_dscu.dscu_svc_t_dmc_platform_mismatch
    dmc_failed = _ida_dscu.dscu_svc_t_dmc_failed

    def match_dependencies(self, path: str, flags: int=0
        ) ->'dscu_svc_t::depmatch_code_t':
        return _ida_dscu.dscu_svc_t_match_dependencies(self, path, flags)

    def dump_layout(self, *args) ->None:
        return _ida_dscu.dscu_svc_t_dump_layout(self, *args)


_ida_dscu.dscu_svc_t_swigregister(dscu_svc_t)
FSF_LOADED_IMAGES_ONLY = _ida_dscu.FSF_LOADED_IMAGES_ONLY
"""Skip export tables of images that have not been loaded yet.
"""
FSF_CASE_INSENSITIVE = _ida_dscu.FSF_CASE_INSENSITIVE
"""Match `needle` case-insensitively.
"""
FSSF_SCOPE_IMAGES = _ida_dscu.FSSF_SCOPE_IMAGES
"""Limit scanning to images.
"""
FSSF_SCOPE_FILES = _ida_dscu.FSSF_SCOPE_FILES
"""Scan entire files.
"""
FSSF_SCOPE_MASK = _ida_dscu.FSSF_SCOPE_MASK
"""Scope mask.
"""
FSSF_IMAGES_SCOPE_DATA_SECTIONS = _ida_dscu.FSSF_IMAGES_SCOPE_DATA_SECTIONS
"""When `FSSF_SCOPE_IMAGES`, limit scanning to data sections.
"""
FSSF_IMAGES_SCOPE_ALL = _ida_dscu.FSSF_IMAGES_SCOPE_ALL
"""When `FSSF_SCOPE_IMAGES`, scan all sections.
"""
FSSF_IMAGES_SCOPE_MASK = _ida_dscu.FSSF_IMAGES_SCOPE_MASK
"""Images scope mask.
"""
FSSF_FILES_INCLUDE_SYMBOLS = _ida_dscu.FSSF_FILES_INCLUDE_SYMBOLS
"""When scanning files, include the .symbols pool.
"""
FSSF_FILES_INCLUDE_BRANCH_MAPPINGS = (_ida_dscu.
    FSSF_FILES_INCLUDE_BRANCH_MAPPINGS)
"""When scanning files, include branch mapping files.
"""
FSSF_FILES_INCLUDE_OTHER = _ida_dscu.FSSF_FILES_INCLUDE_OTHER
"""When scanning files, include other adjacent files.
"""
FSSF_CASE_INSENSITIVE = _ida_dscu.FSSF_CASE_INSENSITIVE
"""Match `needle` case-insensitively.
"""
MDF_ALLOW_CPU_MISMATCH = _ida_dscu.MDF_ALLOW_CPU_MISMATCH
"""Perform match operation despite the CPU architecture of the external file & the DSC not matching.
"""
MDF_ALLOW_PLATFORM_MISMATCH = _ida_dscu.MDF_ALLOW_PLATFORM_MISMATCH
"""Perform match operation despite the platform of the external file & the DSC not matching.
"""
DLF_VALIDATE = _ida_dscu.DLF_VALIDATE
"""Perform validation of persisted layout information.
"""
DLF_VALIDATE_HARD = _ida_dscu.DLF_VALIDATE_HARD
"""Do a lot more validating (time-consuming).
"""
DLF_TOPLEVEL_INPUT_PATH = _ida_dscu.DLF_TOPLEVEL_INPUT_PATH
"""Dump the DSC's (toplevel) input path.
"""
DLF_TOPLEVEL_DETAILS = _ida_dscu.DLF_TOPLEVEL_DETAILS
"""Dump some additional details about the toplevel file.
"""
DLF_TOPLEVEL = _ida_dscu.DLF_TOPLEVEL
"""Alias.
"""
DLF_FILES = _ida_dscu.DLF_FILES
"""Dump information about files composing this DSC.
"""
DLF_MAPPINGS = _ida_dscu.DLF_MAPPINGS
"""Dump information about high-level mappings described in files composing this DSC.
"""
DLF_IMAGES = _ida_dscu.DLF_IMAGES
"""Dump information about images (i.e., libraries) found in this DSC.
"""
DLF_IMAGES_DEPENDENCIES = _ida_dscu.DLF_IMAGES_DEPENDENCIES
"""Dump information about each image's dependencies.
"""
DLF_IMAGES_REGIONS = _ida_dscu.DLF_IMAGES_REGIONS
"""Dump information about each image's known regions.
"""
DLF_ISLANDS = _ida_dscu.DLF_ISLANDS
"""Dump information about branch islands.
"""
DLF_ISLANDS_REGIONS = _ida_dscu.DLF_ISLANDS_REGIONS
"""Dump information about each branch island's known regions.
"""
DLF_GOTS = _ida_dscu.DLF_GOTS
"""Dump information about known GOT's in this DSC.
"""
DLF_UNKNOWN_REGIONS = _ida_dscu.DLF_UNKNOWN_REGIONS
"""Dump information about the unknown (covered but unidentified) regions of this DSC.
"""
DLF_CACHE_DATA = _ida_dscu.DLF_CACHE_DATA
"""Dump information about known cache-wide data regions.
"""
DLF_ALL = _ida_dscu.DLF_ALL
