
/*
Extension module for cgrophy

Documentation used:
https://docs.python.org/3.14/extending/extending.html
*/

#define PY_SSIZE_T_CLEAN
#include <Python.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>

#include "hmac.h"
#include "hash.h"

typedef struct Hmac {
    PyObject_HEAD
    CgrophyHmac *hmac;
} Hmac;

#define HASH_FUNCTION_CNT 2

static int hmac_get_hash_function(const char *name);
static const char* hash_function_names[HASH_FUNCTION_CNT] = {
    "sha1",
    "sha256"
};

static const CgrophyHashFuncType hash_function_types[HASH_FUNCTION_CNT] = {
    SHA1,
    SHA256
};

/* - - - Class API - - - */

static PyObject *Hmac_update(PyObject *op, PyObject *args) {
    PyObject *o;
    Hmac *self;

    /* Verify argument type */
    o = &args[0];

    if (!PyBytes_Check(o))
    {
        PyErr_SetString(PyExc_ValueError, "update() expects a bytes-like object");
        return NULL;
    }

    self = (Hmac *)op;

    /* interact with library */
    //TODO (brett): get weak ref to pybytes obj - - - PyBytes_AsString(o)
    //TODO (brett): Py_ssize_t wraps ssize_t which is a signed int. cgrophy expects len as size_t which is unsigned
    assert(PyBytes_Size(o) >= 0);
    hmac_update(self->hmac, (void *)PyBytes_AsString(o), PyBytes_Size(o));

    Py_INCREF(Py_None);
    return Py_None;
}

static PyObject *Hmac_digest(PyObject *op) {
    Hmac *self;
    unsigned long digest_size;
    unsigned char *digest;
    PyObject *res;

    self = (Hmac *)op;

    /* allocate memory for digest */
    digest_size = hmac_digest_size(self->hmac);
    digest = (unsigned char *)malloc(sizeof(*digest) * digest_size);

    /* finalize digest */
    hmac_final(self->hmac, digest);

    /* do we need to inc ref count here or does client do that. From examples it seems like
     * client is responsible for owning reference to the handle we return ? */
    //TODO( brett); PyBytes expects char * but the digest assumes unsigned char
    res = PyBytes_FromStringAndSize(digest, digest_size);

    free(digest);

    return res;
}

/* Class internals */

static PyObject *Hmac_new(PyTypeObject *type, PyObject *args, PyObject *kwds) {

    Hmac *self;
    CgrophyHashFuncType hash_function_type;
    char *key;
    Py_ssize_t key_len;
    char *hash_function_name;
    int hash_function_idx;

    static char *kwlist[] = {"key", "hash_func", NULL};

    self = (Hmac *)type->tp_alloc(type, 0);
    if (self != NULL) {
      self->hmac = hmac_new();
      if (self->hmac == NULL)
      {
          Py_DECREF(self);
          return NULL;
      }
    }

    /* get arguments */
    if (!PyArg_ParseTupleAndKeywords(args, kwds, "y#z", kwlist, &key, &key_len, &hash_function_name))
    {
        Py_DECREF(self);
        return NULL;
    }

    hash_function_idx = hmac_get_hash_function(hash_function_name);
    if(hash_function_idx < 0 || hash_function_idx > (HASH_FUNCTION_CNT - 1))
    {
        Py_DECREF(self);
        return NULL;
    }
    hash_function_type = hash_function_types[hash_function_idx];

    // todo(brett): key len expects unsigned integer (size_t). Py_ssize_t is a signed integer.
    hmac_init(self->hmac, (unsigned char *)key, (size_t)key_len, hash_function_type);

    return (PyObject *)self;
}

static void Hmac_dealloc(PyObject *op)
{
    Hmac *self = (Hmac *)op;
    hmac_destroy(self->hmac);
    Py_TYPE(self)->tp_free(self);
}

static PyMethodDef Hmac_methods[] = {
    { "update", _PyCFunction_CAST(Hmac_update), METH_O, "Expand message being hashed" },
    { "digest", _PyCFunction_CAST(Hmac_digest), METH_NOARGS, "Finalize hash and get digest of message" },
    {NULL} /* Sentinel */
};

PyTypeObject HmacType = {
    PyVarObject_HEAD_INIT(NULL, 0)
    "cgrophy.hmac.Hmac",                                    /* tp_name */
    sizeof(Hmac),                                           /* tp_basicsize */
    0,                                                      /* tp_itemsize */
    /* methods */
    Hmac_dealloc,                                           /* tp_dealloc */
    0,                                                      /* tp_vectorcall_offset */
    0,                                                      /* tp_getattr */
    0,                                                      /* tp_setattr */
    0,                                                      /* tp_as_async */
    0,                                                      /* tp_repr */
    0,                                                      /* tp_as_number */
    0,                                                      /* tp_as_sequence */
    0,                                                      /* tp_as_mapping */
    0,                                                      /* tp_hash */
    0,                                                      /* tp_call */
    0,                                                      /* tp_str */
    0,                                                      /* tp_getattro */
    0,                                                      /* tp_setattro */
    0,                                                      /* tp_as_buffer */
    Py_TPFLAGS_DEFAULT,                                     /* tp_flags */
    "Class for Keyed-Hash Message Authentication Codes",    /* tp_doc */
    0,                                                      /* tp_traverse */
    0,                                                      /* tp_clear */
    0,                                                      /* tp_richcompare */
    0,                                                      /* tp_weaklistoffset */
    0,                                                      /* tp_iter */
    0,                                                      /* tp_iternext */
    Hmac_methods,                                           /* tp_methods */
    0,                                                      /* tp_members */
    0,                                                      /* tp_getset */
    0,                                                      /* tp_base */
    0,                                                      /* tp_dict */
    0,                                                      /* tp_descr_get */
    0,                                                      /* tp_descr_set */
    0,                                                      /* tp_dictoffset */
    0,                                                      /* tp_init */
    0,                                                      /* tp_alloc */
    Hmac_new,                                               /* tp_new */
    0,                                                      /* tp_free */
    0,
};

static int hmac_get_hash_function(const char *name)
{
    int i;
    for(i = 0; i < HASH_FUNCTION_CNT; i++)
    {
        if((strcmp(hash_function_names[i], name)) == 0)
            return i;
    }
    errno = EINVAL;
    return -1;
}
