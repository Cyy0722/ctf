"""Indexer API: search functions, names, local types, segments and function comments.

The indexer maintains a data structure optimized for substring matching, allowing queries to be answered quickly regardless of database size. Substring matching is further accelerated using multiple threads. 
    """
from __future__ import annotations
from sys import version_info as _swig_python_version_info
if __package__ or '.' in __name__:
    from . import _ida_indexer
else:
    import _ida_indexer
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
SWIG_PYTHON_LEGACY_BOOL = _ida_indexer.SWIG_PYTHON_LEGACY_BOOL
from typing import Tuple, List, Union
import ida_idaapi
INVALID_SUBIDX_ID = _ida_indexer.INVALID_SUBIDX_ID
"""Invalid / unset value.
"""
SUBIDX_FUNCTIONS = _ida_indexer.SUBIDX_FUNCTIONS
"""Functions (mangled and demangled names).
"""
SUBIDX_LTYPES = _ida_indexer.SUBIDX_LTYPES
"""Local types defined in the IDB.
"""
SUBIDX_NAMES = _ida_indexer.SUBIDX_NAMES
"""Names in the name list (both mangled and demangled).
"""
SUBIDX_SEGMENTS = _ida_indexer.SUBIDX_SEGMENTS
"""Segment names.
"""
SUBIDX_FUNCTION_COMMENTS = _ida_indexer.SUBIDX_FUNCTION_COMMENTS
"""Non-repeatable function comments.
"""
SUBIDX_REPEATABLE_FUNCTION_COMMENTS = (_ida_indexer.
    SUBIDX_REPEATABLE_FUNCTION_COMMENTS)
"""Repeatable function comments.
"""


class match_range_t(object):
    thisown = property(lambda x: x.this.own(), lambda x, v: x.this.own(v),
        doc='The membership flag')
    __repr__ = _swig_repr
    start: int = property(_ida_indexer.match_range_t_start_get,
        _ida_indexer.match_range_t_start_set)
    """Index of the first matched character.
"""
    end: int = property(_ida_indexer.match_range_t_end_get, _ida_indexer.
        match_range_t_end_set)
    """One past the last matched character.
"""

    def __init__(self):
        _ida_indexer.match_range_t_swiginit(self, _ida_indexer.
            new_match_range_t())
    __swig_destroy__ = _ida_indexer.delete_match_range_t


_ida_indexer.match_range_t_swigregister(match_range_t)
STR_MATCH = _ida_indexer.STR_MATCH
"""Substring match (default). Fast and exact.
"""
FUZZY = _ida_indexer.FUZZY
"""Fuzzy match. Tolerates typos and abbreviations. 
          """


class match_config_t(object):
    thisown = property(lambda x: x.this.own(), lambda x, v: x.this.own(v),
        doc='The membership flag')
    __repr__ = _swig_repr
    cb: int = property(_ida_indexer.match_config_t_cb_get, _ida_indexer.
        match_config_t_cb_set)
    """Size of this structure. Used for forward compatibility.
"""
    mode: 'match_mode_t' = property(_ida_indexer.match_config_t_mode_get,
        _ida_indexer.match_config_t_mode_set)
    """Matching algorithm to use.
"""
    score_cutoff: int = property(_ida_indexer.
        match_config_t_score_cutoff_get, _ida_indexer.
        match_config_t_score_cutoff_set)
    """Minimum score, in percent (fuzzy mode only). Results below this threshold are discarded.
"""
    max_results: int = property(_ida_indexer.match_config_t_max_results_get,
        _ida_indexer.match_config_t_max_results_set)
    """Maximum number of results to return.
"""

    def __init__(self):
        _ida_indexer.match_config_t_swiginit(self, _ida_indexer.
            new_match_config_t())
    __swig_destroy__ = _ida_indexer.delete_match_config_t


_ida_indexer.match_config_t_swigregister(match_config_t)


class search_result_data_t(object):
    thisown = property(lambda x: x.this.own(), lambda x, v: x.this.own(v),
        doc='The membership flag')
    __repr__ = _swig_repr
    __swig_destroy__ = _ida_indexer.delete_search_result_data_t

    def size(self) ->int:
        """Number of results.
"""
        return _ida_indexer.search_result_data_t_size(self)

    def get_name(self, index: int) ->'std::string_view':
        """Name of result at `index`.
"""
        return _ida_indexer.search_result_data_t_get_name(self, index)

    def get_score(self, index: int) ->int:
        """Match score of result at `index`, in percent [0, 100].
"""
        return _ida_indexer.search_result_data_t_get_score(self, index)

    def get_ea(self, index: int) ->ida_idaapi.ea_t:
        """Effective address of result at `index`, or BADADDR for local types.
"""
        return _ida_indexer.search_result_data_t_get_ea(self, index)

    def get_netnode_idx(self, index: int) ->'nodeidx_t':
        """Netnode index of result at `index`.
"""
        return _ida_indexer.search_result_data_t_get_netnode_idx(self, index)

    def get_ltype_ordinal(self, index: int) ->int:
        """Local type ordinal of result at `index`, or 0 if not a local type.
"""
        return _ida_indexer.search_result_data_t_get_ltype_ordinal(self, index)

    def get_ltype_type(self, index: int) ->'type_t':
        """BT_* type code of the local type at `index` (valid when get_ltype_ordinal() != 0).
"""
        return _ida_indexer.search_result_data_t_get_ltype_type(self, index)

    def get_subindex(self, index: int) ->'subindex_typeid_t':
        """Sub-index that produced result at `index` (e.g. SUBIDX_FUNCTIONS).
"""
        return _ida_indexer.search_result_data_t_get_subindex(self, index)

    def get_match_ranges_count(self, index: int) ->int:
        """Number of matched character ranges for result at `index`.
"""
        return _ida_indexer.search_result_data_t_get_match_ranges_count(self,
            index)

    def get_match_range(self, index: int, range_idx: int) ->'match_range_t':
        """Returns the `range_idx'th` matched range for result at `index`.
"""
        return _ida_indexer.search_result_data_t_get_match_range(self,
            index, range_idx)

    def get_match_line_range(self, index: int) ->'match_range_t':
        """For function-comment results, the range within get_name_str() that holds the matched comment line. Returns {0, 0} for all other result types. 
        """
        return _ida_indexer.search_result_data_t_get_match_line_range(self,
            index)

    def empty(self) ->bool:
        return _ida_indexer.search_result_data_t_empty(self)

    def __init__(self):
        if self.__class__ == search_result_data_t:
            _self = None
        else:
            _self = self
        _ida_indexer.search_result_data_t_swiginit(self, _ida_indexer.
            new_search_result_data_t(_self))

    def __disown__(self):
        self.this.disown()
        _ida_indexer.disown_search_result_data_t(self)
        return weakref.proxy(self)


_ida_indexer.search_result_data_t_swigregister(search_result_data_t)


def indexer_is_enabled() ->bool:
    """Returns true if the indexer is enabled for the current database. The indexer is controlled by the ENABLE_INDEXER configuration option and requires the database to have been opened with indexing support. 
        """
    return _ida_indexer.indexer_is_enabled()


def indexer_match_all(query: str, config: 'match_config_t'
    ) ->'search_result_data_t *':
    """Search all sub-indexes for `query` using `config`. 
        
:returns: a heap-allocated result set; the caller must delete it. Returns nullptr if the indexer is not enabled."""
    return _ida_indexer.indexer_match_all(query, config)


def indexer_match(subindex_id: 'subindex_typeid_t', query: str, config:
    'match_config_t') ->'search_result_data_t *':
    """Search a single sub-index identified by `subindex_id` for `query`. 
        
:returns: a heap-allocated result set; the caller must delete it. Returns nullptr if the indexer is not enabled or `subindex_id` is invalid."""
    return _ida_indexer.indexer_match(subindex_id, query, config)
