import { authenticateRequest } from './_crypto.js';

function mergeById(arrA, arrB, deletedMap = {}) {
  const map = new Map();
  const now = Date.now();

  (Array.isArray(arrA) ? arrA : []).forEach(item => {
    if (item && item.id) {
      const delTs = deletedMap[item.id] || 0;
      if (!delTs || (item._updatedAt || 0) > delTs) {
        map.set(item.id, item);
      }
    }
  });

  (Array.isArray(arrB) ? arrB : []).forEach(item => {
    if (!item || !item.id) return;
    const delTs = deletedMap[item.id] || 0;
    const itemTs = item._updatedAt || 0;
    if (delTs && itemTs <= delTs) return;

    const existing = map.get(item.id);
    if (!existing) {
      map.set(item.id, { ...item, _updatedAt: itemTs || now });
    } else if (itemTs > (existing._updatedAt || 0)) {
      map.set(item.id, {
        ...item,
        thumbnail: item.thumbnail || existing.thumbnail || ''
      });
    }
  });

  return Array.from(map.values());
}

function mergeDeletedMaps(delA = {}, delB = {}) {
  const out = { exams: {}, students: {}, results: {} };
  ['exams', 'students', 'results'].forEach(col => {
    const srcA = (delA && delA[col]) || {};
    const srcB = (delB && delB[col]) || {};
    const keys = new Set([...Object.keys(srcA), ...Object.keys(srcB)]);
    keys.forEach(k => {
      out[col][k] = Math.max(Number(srcA[k] || 0), Number(srcB[k] || 0));
    });
  });
  return out;
}

function mergeActivityLogs(logsA = [], logsB = []) {
  const map = new Map();
  (Array.isArray(logsA) ? logsA : []).forEach(a => { if (a && a.id) map.set(a.id, a); });
  (Array.isArray(logsB) ? logsB : []).forEach(a => { if (a && a.id) map.set(a.id, a); });
  return Array.from(map.values())
    .sort((a, b) => (b.timestamp || 0) - (a.timestamp || 0))
    .slice(0, 250);
}

export async function onRequestGet(context) {
  const { request, env } = context;
  const auth = await authenticateRequest(request, env);
  if (!auth.ok) {
    return jsonResponse({ ok: false, error: auth.error }, auth.status);
  }

  // El room de trabajo es exactamente el usuario autenticado
  const room = auth.user.username;
  const row = await env.DB.prepare(
    'SELECT exams_json, students_json, results_json, deleted_json, activity_json FROM room_data WHERE room = ?'
  )
    .bind(room)
    .first();

  if (!row) {
    return jsonResponse({
      room,
      exams: [],
      students: [],
      results: [],
      deletedItems: { exams: {}, students: {}, results: {} },
      activityLogs: []
    });
  }

  return jsonResponse({
    room,
    exams: safeParse(row.exams_json, []),
    students: safeParse(row.students_json, []),
    results: safeParse(row.results_json, []),
    deletedItems: safeParse(row.deleted_json, { exams: {}, students: {}, results: {} }),
    activityLogs: safeParse(row.activity_json, [])
  });
}

export async function onRequestPost(context) {
  const { request, env } = context;
  const auth = await authenticateRequest(request, env);
  if (!auth.ok) {
    return jsonResponse({ ok: false, error: auth.error }, auth.status);
  }

  let incoming;
  try {
    incoming = await request.json();
  } catch {
    return jsonResponse({ ok: false, error: 'JSON inválido.' }, 400);
  }

  const room = auth.user.username;
  const existingRow = await env.DB.prepare(
    'SELECT exams_json, students_json, results_json, deleted_json, activity_json FROM room_data WHERE room = ?'
  )
    .bind(room)
    .first();

  const dbExams = existingRow ? safeParse(existingRow.exams_json, []) : [];
  const dbStudents = existingRow ? safeParse(existingRow.students_json, []) : [];
  const dbResults = existingRow ? safeParse(existingRow.results_json, []) : [];
  const dbDeleted = existingRow ? safeParse(existingRow.deleted_json, { exams: {}, students: {}, results: {} }) : { exams: {}, students: {}, results: {} };
  const dbActivity = existingRow ? safeParse(existingRow.activity_json, []) : [];

  const mergedDeleted = mergeDeletedMaps(dbDeleted, incoming.deletedItems);
  const mergedExams = mergeById(dbExams, incoming.exams, mergedDeleted.exams);
  const mergedStudents = mergeById(dbStudents, incoming.students, mergedDeleted.students);
  const mergedResults = mergeById(dbResults, incoming.results, mergedDeleted.results);
  const mergedActivity = mergeActivityLogs(dbActivity, incoming.activityLogs);

  const now = Date.now();
  await env.DB.prepare(
    `INSERT INTO room_data (room, exams_json, students_json, results_json, deleted_json, activity_json, updated_at)
     VALUES (?, ?, ?, ?, ?, ?, ?)
     ON CONFLICT(room) DO UPDATE SET
       exams_json = excluded.exams_json,
       students_json = excluded.students_json,
       results_json = excluded.results_json,
       deleted_json = excluded.deleted_json,
       activity_json = excluded.activity_json,
       updated_at = excluded.updated_at`
  )
    .bind(
      room,
      JSON.stringify(mergedExams),
      JSON.stringify(mergedStudents),
      JSON.stringify(mergedResults),
      JSON.stringify(mergedDeleted),
      JSON.stringify(mergedActivity),
      now
    )
    .run();

  return jsonResponse({
    room,
    exams: mergedExams,
    students: mergedStudents,
    results: mergedResults,
    deletedItems: mergedDeleted,
    activityLogs: mergedActivity
  });
}

function safeParse(str, fallback) {
  try {
    return JSON.parse(str);
  } catch {
    return fallback;
  }
}

function jsonResponse(obj, status = 200) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8' }
  });
}
