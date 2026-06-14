import React from 'react'
import { Navigate, useParams } from 'react-router-dom'

export default function FindingDetail() {
  const { cveId } = useParams()
  return <Navigate to={`/risks/${cveId}`} replace />
}
